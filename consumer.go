package fidiba

// Background jobs and queue messages (spec/wire-format.md "Background jobs and queue messages"): a job is an exchange
// with method JOB. A Consumer's message is recorded too, and replay mode delivers it to the handler again: through
// Middleware on the app's own port, or on a port of the SDK's own (FIDIBA_JOB_PORT) for a worker that serves no HTTP.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"
)

const (
	jobPath   = "/__fidiba/job"
	jobReady  = "/__fidiba/ready"
	jobHeader = "x-fidiba-job"
	// maxMessage bounds a replayed message, which is one recorded body: far under this.
	maxMessage = 32 << 20
	// registerWait is how long after the start a message waits for its consumer to be made: the port can answer
	// before the app has made them all.
	registerWait = 5 * time.Second
)

type messageHandler func(ctx context.Context, message []byte) error

// Every consumer the process made, by name. The last one of a name wins.
var (
	consumersMu sync.RWMutex
	consumers   = map[string]messageHandler{}
)

// Consumer wraps a queue message handler:
//
//	onOrder := fidiba.Consumer("orders", func(ctx context.Context, o Order) error { ... })
//	...
//	err := onOrder(ctx, msg.Value)
//
// Each message is recorded as an exchange (method JOB, route name) with the message as its body, and in replay mode
// Fidiba delivers recorded messages to the handler. The message is JSON, decoded into M; with M []byte or
// json.RawMessage the handler gets its bytes. A message that is not JSON is recorded without its body, so it is never
// replayed. Make the consumer when the program starts.
func Consumer[M any](name string, handler func(ctx context.Context, message M) error) func(ctx context.Context, message []byte) error {
	run := func(ctx context.Context, message []byte) error {
		var m M
		switch p := any(&m).(type) {
		case *[]byte:
			*p = message
		case *json.RawMessage:
			*p = message
		default:
			if err := json.Unmarshal(message, &m); err != nil {
				return fmt.Errorf("message of %s: %w", name, err)
			}
		}
		return handler(ctx, m)
	}
	consumersMu.Lock()
	consumers[name] = run
	consumersMu.Unlock()
	return func(ctx context.Context, message []byte) error { return runJob(ctx, name, "", message, run) }
}

// Job records one run of a background job as an exchange (method JOB, route name). For a queue message use Consumer,
// whose messages can be replayed.
func Job(ctx context.Context, name string, fn func(ctx context.Context) error) error {
	return runJob(ctx, name, "", nil, func(ctx context.Context, _ []byte) error { return fn(ctx) })
}

// Replaying reports whether the SDK is in replay mode. A worker uses it to leave its broker alone:
//
//	if fidiba.Replaying() {
//		select {} // Fidiba delivers the messages; the process must stay up
//	}
func Replaying() bool {
	s := getState()
	return s != nil && s.cfg.mode == ModeReplay
}

func runJob(ctx context.Context, name, replayID string, message []byte, fn messageHandler) (err error) {
	s := getState()
	if s == nil || !s.enabled.Load() {
		return fn(ctx, message)
	}
	x := s.startExchange("", replayID)
	x.method, x.url, x.route = "JOB", name, name
	if x.bodies && len(message) > 0 && json.Valid(message) {
		x.reqHeader = map[string][]string{"content-type": {"application/json"}}
		x.reqBytes, x.reqEnded = len(message), true
		x.markCut(len(message), s.cfg.maxBodyBytes)
		if take := min(len(message), s.cfg.maxBodyBytes); s.reserve(x, take) {
			x.reqBody = slices.Clone(message[:take]) // brokers reuse their buffers
		}
	}
	done := func(status int, f *failure) {
		x.mu.Lock()
		x.status = status
		x.mu.Unlock()
		if f != nil {
			x.setFailure(*f, true)
		}
		s.finish(x)
	}
	returned := false
	defer func() {
		if returned {
			return
		}
		if p := recover(); p != nil {
			done(500, &failure{"exception", fmt.Sprint(p), appFrames(3)})
			panic(p)
		}
		done(500, &failure{"exception", "the job ended its goroutine (runtime.Goexit)", nil})
	}()
	err = fn(withExchange(ctx, x), message)
	if returned = true; err != nil {
		done(500, &failure{"exception", errorText(err), nil})
	} else {
		done(200, nil)
	}
	return err
}

// findConsumer is the handler of a name. Soon after the start it waits for one that is not made yet.
func (s *sdkState) findConsumer(ctx context.Context, name string) messageHandler {
	for {
		consumersMu.RLock()
		h := consumers[name]
		consumersMu.RUnlock()
		if h != nil || time.Since(s.startedAt) > registerWait {
			return h
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// serveJob runs a recorded message the replay driver sends (replay mode only). It reports false for any other request,
// which is the app's.
func (s *sdkState) serveJob(w http.ResponseWriter, r *http.Request) bool {
	id, name := r.Header.Get(ReplayHeader), r.Header.Get(jobHeader)
	if s.cfg.mode != ModeReplay || r.Method != http.MethodPost || r.URL.Path != jobPath || id == "" || name == "" {
		return false
	}
	name, err := url.PathUnescape(name)
	message, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMessage))
	if err != nil || readErr != nil || !json.Valid(message) {
		w.WriteHeader(http.StatusBadRequest)
		return true
	}
	h := s.findConsumer(r.Context(), name)
	if h == nil {
		w.WriteHeader(http.StatusNotFound)
		return true
	}
	status := http.StatusOK
	func() {
		defer func() {
			if recover() != nil { // recorded as the handler's failure
				status = http.StatusInternalServerError
			}
		}()
		// The driver going away must not cancel the handler half-way: its output line would be another run's.
		if runJob(context.WithoutCancel(r.Context()), name, id, message, h) != nil {
			status = http.StatusInternalServerError
		}
	}()
	w.Header().Set(jobHeader, "ran")
	w.WriteHeader(status)
	return true
}

// listenForJobs serves the job path on a port of its own (FIDIBA_JOB_PORT), for a worker that serves no HTTP. Nothing
// it answers is recorded, apart from the messages themselves.
func (s *sdkState) listenForJobs(port string) {
	ln, err := net.Listen("tcp", ":"+port)
	if err != nil {
		say("FIDIBA_JOB_PORT: %v; recorded messages cannot be delivered here", err)
		return
	}
	s.jobServer = &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == jobReady {
			consumersMu.RLock()
			names := make([]string, 0, len(consumers))
			for n := range consumers {
				names = append(names, n)
			}
			consumersMu.RUnlock()
			slices.Sort(names)
			w.Header().Set("content-type", "application/json")
			if len(names) == 0 {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			_ = json.NewEncoder(w).Encode(map[string][]string{"consumers": names})
			return
		}
		if !s.serveJob(w, r) {
			http.NotFound(w, r)
		}
	})}
	go func() {
		if err := s.jobServer.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			say("FIDIBA_JOB_PORT: %v", err)
		}
	}()
}
