package fidiba

// Inbound HTTP (net/http): one exchange per request. Wrap the outermost handler:
//
//	http.ListenAndServe(addr, fidiba.Middleware(mux))
//
// With Go 1.22+ ServeMux the route template comes from r.Pattern; other routers call SetRoute.

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ReplayHeader carries the recorded exchange id in replay mode. The SDK strips it before the app sees the request.
const ReplayHeader = "x-fidiba-exchange-id"

// methodName is the method to record. A client can send any word as one, and it is not masked, so what looks like no
// method is OTHER.
func methodName(said string) string {
	if said == "JOB" { // what a job is recorded with
		return "OTHER"
	}
	for _, m := range [...]string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions} {
		if said == m {
			return m // said is a part of the whole request line, and would keep it in memory
		}
	}
	for i, c := range []byte(said) {
		if i >= 20 || (c < 'A' || c > 'Z') && (c != '-' || i == 0) {
			return "OTHER"
		}
	}
	return cmp.Or(strings.Clone(said), "OTHER")
}

// Middleware captures every request handled by next.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := getState()
		if s == nil || !s.enabled.Load() {
			next.ServeHTTP(w, r)
			return
		}
		if s.serveJob(w, r) {
			return
		}
		replayID := ""
		if s.cfg.mode == ModeReplay {
			replayID = r.Header.Get(ReplayHeader)
			r.Header.Del(ReplayHeader)
		}
		covEnd := func() {}
		if s.cov != nil {
			// What ran since the last boundary is startup or idle code; what runs from here to the end take is this
			// exchange's. The end take comes before the replay output is written (the coverage runner waits for that
			// output before sending the next request, so the next begin cannot overlap this exchange).
			s.cov.begin()
			taken := false
			covEnd = func() {
				if !taken {
					taken = true
					s.cov.end(replayID)
				}
			}
			defer covEnd()
		}
		if !s.watched(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		x := s.startExchange(traceIDFrom(r.Header.Get("traceparent")), replayID)
		x.method = methodName(r.Method)
		x.url, x.path = r.URL.RequestURI(), r.URL.Path
		x.reqHeader = r.Header.Clone()
		rw := &captureWriter{ResponseWriter: w, ctx: r.Context(), x: x, s: s, limit: s.cfg.maxBodyBytes, http1: r.ProtoMajor < 2}
		rw.flushed.Store(-1)
		addr, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		rw.copies = rw.http1 && r.TLS == nil && addr != nil && addr.Network() == "tcp"
		rw.http10 = !r.ProtoAtLeast(1, 1)
		if srv, _ := r.Context().Value(http.ServerContextKey).(*http.Server); srv != nil {
			if srv.WriteTimeout > 0 {
				rw.until(&rw.deadline, x.startedAt.Add(srv.WriteTimeout))
			}
			rw.readTimeout = srv.ReadTimeout
		}
		x.clientGone = rw.clientGone
		// r stays as it is: net/http goes by the type of its Body when it decides what to do with the rest of an upload.
		r2 := r.WithContext(withExchange(r.Context(), x))
		if r.Body != nil && r.Body != http.NoBody {
			x.reqLeft = r.ContentLength
			r2.Body = &teeBody{rc: r.Body, x: x, s: s, w: rw, limit: s.cfg.maxBodyBytes}
			rw.uploading.Store(rw.http1)
		}
		defer func() {
			p := recover()
			if r.MultipartForm == nil {
				r.MultipartForm = r2.MultipartForm // net/http removes its files
			}
			r.Pattern = r2.Pattern // for middleware outside this one
			x.mu.Lock()
			if x.route == "" && r2.Pattern != "" {
				x.route = CanonicalRoute(r2.Pattern)
			}
			x.mu.Unlock()
			rw.ended(p)
			covEnd()
			s.finish(x)
			if p != nil {
				panic(p)
			}
		}()
		next.ServeHTTP(rw, r2)
	})
}

// traceIDFrom reads the trace id of a W3C traceparent header.
func traceIDFrom(tp string) string {
	const hex = "0123456789abcdef"
	if len(tp) < 36 || tp[2] != '-' || tp[35] != '-' || strings.Trim(tp[:2], hex) != "" {
		return ""
	}
	if id := tp[3:35]; strings.Trim(id, hex) == "" && strings.Trim(id, "0") != "" {
		return id
	}
	return ""
}

// appFrames returns up to n function names from the caller's stack, skipping the runtime, the standard library and
// this SDK.
func appFrames(n int) []string {
	pcs := make([]uintptr, 32)
	k := runtime.Callers(3, pcs)
	frames := runtime.CallersFrames(pcs[:k])
	var out []string
	for len(out) < n {
		f, more := frames.Next()
		fn := f.Function
		if fn != "" && !isStdlib(fn) && !strings.HasPrefix(fn, "github.com/fidiba-dev/fidiba-go.") && strings.Contains(fn, ".") {
			if i := strings.LastIndex(fn, "/"); i >= 0 {
				fn = fn[i+1:]
			}
			out = append(out, fn)
		}
		if !more {
			break
		}
	}
	return out
}

// stdlibRoots are the top-level packages of the Go standard library (go list std).
var stdlibRoots = toSet("archive bufio bytes cmp compress container context crypto database debug embed encoding errors " +
	"expvar flag fmt go hash html image index internal io iter log maps math mime net os path plugin reflect regexp " +
	"runtime slices sort strconv strings structs sync syscall testing text time unicode unique unsafe weak vendor")

// isStdlib reports whether a frame's function belongs to the standard library (its import path's first element).
func isStdlib(fn string) bool {
	// The first path element: a module path's has a dot (example.com, go.acme.dev); std's never does.
	root, _, hasSlash := strings.Cut(fn, "/")
	if !hasSlash {
		root, _, _ = strings.Cut(fn, ".") // a top-level package: "fmt.Println", "main.handler"
	} else if strings.Contains(root, ".") {
		return false
	}
	return stdlibRoots[root]
}

// teeBody copies what the app reads into the exchange, up to limit bytes.
type teeBody struct {
	rc    io.ReadCloser
	x     *exchange
	s     *sdkState
	w     *captureWriter
	limit int
}

// wholeJSON reports whether body is one complete JSON object or array of a JSON media type. Any other value could go on
// (12 of 123).
func wholeJSON(contentType string, body []byte) bool {
	b := bytes.TrimLeft(body, " \t\r\n")
	return isJSONType(mediaType(contentType)) && len(b) > 0 && (b[0] == '{' || b[0] == '[') && json.Valid(b)
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 && t.x.wantBodies {
		t.x.mu.Lock()
		t.x.reqBytes += n
		t.x.reqLeft -= int64(n)
		t.x.markCut(t.x.reqBytes, t.limit)
		if room := t.limit - len(t.x.reqBody); room > 0 && t.x.bodies {
			take := min(room, n)
			if t.s.reserve(t.x, take) {
				t.x.reqBody = append(t.x.reqBody, p[:take]...)
			} else {
				t.x.bodies = false
			}
		}
		t.x.mu.Unlock()
	}
	if err == io.EOF {
		t.x.mu.Lock()
		t.x.reqEnded = true
		t.x.mu.Unlock()
		t.w.uploading.Store(false)
		t.w.until(&t.w.readBy, time.Time{}) // net/http takes it off
	} else if err != nil {
		if isErr(err, os.ErrDeadlineExceeded) {
			t.w.slow.Store(true)
		}
		t.w.broke(err)
	}
	return n, err
}

func (t *teeBody) Close() error { return t.rc.Close() }

// serverBuffer is how much of an answer net/http keeps until there is more of it, the handler flushes or it returns: the
// client has nothing yet.
const serverBuffer = 4 << 10

// buffers says whether w keeps the whole answer until the handler has returned.
func buffers(w http.ResponseWriter) bool {
	return reflect.TypeOf(w).String() == "*http.timeoutWriter" // http.TimeoutHandler's
}

// captureWriter records status, headers and up to limit bytes of the response body.
type captureWriter struct {
	http.ResponseWriter
	ctx       context.Context // done when the client is gone
	x         *exchange
	s         *sdkState
	limit     int
	wrote     atomic.Bool // the app answered; started says whether any of it was sent
	started   atomic.Bool
	written   atomic.Int64 // bytes of the body, recorded or not
	flushed   atomic.Int64 // those that were surely sent (-1: not even the headers)
	streaming atomic.Bool
	gone      atomic.Bool // the client is: a write to it failed
	overdue   atomic.Bool // so did one because of http.Server's WriteTimeout, or a deadline the app set
	slow      atomic.Bool // reading the request failed because of its ReadTimeout, or a deadline the app set
	uploading atomic.Bool // over HTTP/1, and it can still be read
	http1     bool
	http10    bool
	copies    bool   // net/http's own writer sends what io.Copy gives it at once: see copied
	whole     bool   // unless it cuts the answer into chunks
	sniffing  bool   // net/http will add a Content-Type, from the body's first bytes
	head      []byte // those bytes

	// deadline is when the connection takes no more of the answer: http.Server's WriteTimeout, or what the app set
	// (zero: none). readBy is the one that the app set for reading from it. left is when the request's context ended,
	// noted once there was one of them.
	mu                     sync.Mutex
	deadline, readBy, left time.Time
	readTimeout            time.Duration // http.Server's
	unwatch                func() bool
	broken                 []error // what reading from the client, or writing to it, failed with
}

func (w *captureWriter) until(which *time.Time, t time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if *which = t; w.unwatch == nil && !t.IsZero() {
		w.unwatch = context.AfterFunc(w.ctx, func() {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.left = time.Now()
		})
	}
}

// clientGone says whether the client is known to have left.
func (w *captureWriter) clientGone() bool {
	return w.gone.Load() || errors.Is(w.ctx.Err(), context.Canceled) && !w.stopped()
}

// stopped says whether the request's context ended because of a deadline of the connection's, which net/http makes look
// like a client that left. Over HTTP/1 it does so when one for reading has passed, or something could not be written.
func (w *captureWriter) stopped() bool {
	if w.overdue.Load() {
		return true
	}
	if !w.http1 {
		return w.late()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.slow.Load() || !w.readBy.IsZero() && w.ctx.Err() != nil && !w.endedAt().Before(w.readBy)
}

// endedAt is when the request's context ended, or now. w.mu is held.
func (w *captureWriter) endedAt() time.Time {
	if w.left.IsZero() {
		return time.Now()
	}
	return w.left
}

// saysGone says whether p, which the handler panicked with, is only that nobody gets the answer any more: the client has
// left, or it took too long.
func (w *captureWriter) saysGone(p any) (says bool) {
	defer func() { _ = recover() }() // an error's own Is or Unwrap can panic
	err, ok := p.(error)
	if !ok || !w.clientGone() && !w.overdue.Load() && (w.http1 || !w.late()) {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return errors.Is(err, context.Canceled) || slices.ContainsFunc(w.broken, func(b error) bool { return errors.Is(err, b) })
}

// broke notes an error of the connection's.
func (w *captureWriter) broke(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.broken) < 2 { // an app can try again and again
		w.broken = append(w.broken, err)
	}
}

// SetWriteDeadline notes the deadline an app sets with http.ResponseController.
func (w *captureWriter) SetWriteDeadline(t time.Time) error {
	err := http.NewResponseController(w.ResponseWriter).SetWriteDeadline(t)
	if err == nil {
		w.until(&w.deadline, t)
	}
	return err
}

// SetReadDeadline is the same for reading. Once one has passed, another changes nothing.
func (w *captureWriter) SetReadDeadline(t time.Time) error {
	ended := w.ctx.Err() != nil
	err := http.NewResponseController(w.ResponseWriter).SetReadDeadline(t)
	if err == nil && !ended {
		w.until(&w.readBy, t)
	}
	return err
}

// late says whether the deadline passed before the handler returned, and before the client left. Nothing else tells:
// what net/http still has to send is lost without an error, and over HTTP/2 the context ends as if the client had left.
func (w *captureWriter) late() bool {
	stopped := w.http1 && w.stopped()
	w.mu.Lock()
	defer w.mu.Unlock()
	end := w.endedAt()
	if stopped {
		end = time.Now() // the client is still there
	} else if !w.http1 && w.ctx.Err() != nil {
		end = end.Add(100 * time.Millisecond) // the server's own deadline started a little before the handler did
	}
	return !w.deadline.IsZero() && end.After(w.deadline)
}

func (w *captureWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(code) // informational (103 Early Hints): the final status is still to come
		return
	}
	if code < 100 || code > 999 {
		w.ResponseWriter.WriteHeader(code) // net/http panics, and nothing is sent
		return
	}
	w.sent(code)
	w.ResponseWriter.WriteHeader(code)
}

// sent notes the status and headers of the response.
func (w *captureWriter) sent(code int) {
	if w.wrote.CompareAndSwap(false, true) {
		w.x.mu.Lock()
		w.x.status = code
		w.x.resHeader = w.Header().Clone()
		ct := mediaType(w.Header().Get("content-type"))
		if ct == "text/event-stream" || ct == "application/x-ndjson" {
			w.streaming.Store(true) // streams are not captured
		}
		w.whole = w.http1 && w.x.method != http.MethodHead && (w.http10 || w.Header().Get("Content-Length") != "")
		_, typed := w.Header()["Content-Type"] // set to nil, it is left out
		w.sniffing = !typed && code >= 200 && code != http.StatusNoContent && code != http.StatusNotModified &&
			w.Header().Get("Content-Encoding") == "" && !(w.http1 && w.Header().Get("Transfer-Encoding") != "")
		w.x.mu.Unlock()
	}
}

// sniffLen is how much of a body http.DetectContentType reads.
const sniffLen = 512

// sniffed records the Content-Type net/http adds to a response without one, once it has what it goes by: the first
// sniffLen bytes, or fewer when the handler flushes or returns before.
func (w *captureWriter) sniffed() {
	w.x.mu.Lock()
	defer w.x.mu.Unlock()
	w.sniffedLocked()
}

// sniff takes the first bytes of the body.
func (w *captureWriter) sniff(p []byte) {
	w.x.mu.Lock() // an outer writer with a lock of its own (http.TimeoutHandler) allows writes side by side
	defer w.x.mu.Unlock()
	if w.sniffing {
		if w.head = append(w.head, p[:min(len(p), sniffLen-len(w.head))]...); len(w.head) == sniffLen {
			w.sniffedLocked()
		}
	}
}

func (w *captureWriter) sniffedLocked() {
	if w.sniffing && len(w.head) > 0 {
		w.x.sniffedType = http.DetectContentType(w.head)
	}
	w.sniffing, w.head = false, nil
}

func (w *captureWriter) Write(p []byte) (int, error) {
	if !w.wrote.Load() {
		w.WriteHeader(http.StatusOK)
	}
	w.keep(p)
	before := w.now()
	n, err := w.ResponseWriter.Write(p)
	if w.put(len(p), n, err, before) {
		w.sniff(p)
	} else if n > 0 {
		w.sniff(p[:min(n, len(p))])
	}
	return n, err
}

// keep records a part of the body.
func (w *captureWriter) keep(p []byte) {
	if !w.streaming.Load() {
		w.x.mu.Lock()
		if w.x.wantBodies { // with bodies turned off nothing is missing
			w.x.resBytes += len(p)
			w.x.markCut(w.x.resBytes, w.limit)
		}
		if room := w.limit - len(w.x.resBody); room > 0 && w.x.bodies {
			take := min(room, len(p))
			if w.s.reserve(w.x, take) {
				w.x.resBody = append(w.x.resBody, p[:take]...)
			} else {
				w.x.bodies = false
			}
		}
		w.x.mu.Unlock()
	}
}

// put notes how writing a part of the body went: n of its size were taken. It says whether the headers went out with it
// although the write failed.
func (w *captureWriter) put(size, n int, err error, before moment) (sent bool) {
	written := w.written.Add(int64(n))
	head := w.x.method == http.MethodHead
	// An answer to HEAD is only its headers: HTTP/1 keeps them, and HTTP/2 takes what is written though nobody gets it.
	some := (written > serverBuffer || w.http1 && size == serverBuffer && n == size) && !(head && (w.http1 || before.ended))
	// The rest are the app's own doing.
	lost := err != nil && !isErr(err, http.ErrBodyNotAllowed) &&
		!strings.HasSuffix(errorText(err), "declared Content-Length") && // HTTP/2 has an error of its own for that
		!isErr(err, http.ErrHandlerTimeout) && !isErr(err, http.ErrHijacked)
	if lost && size > serverBuffer && !w.uploading.Load() {
		some = !before.overdue && (w.http1 || !before.ended) // n does not say how far it got
	}
	if sent = lost && w.headSent(before); sent {
		w.out(before, written)
		lost = false
	}
	if some && before.there && !buffers(w.ResponseWriter) {
		w.started.Store(true)
		through := err == nil && (head || n > 2*serverBuffer)
		if through {
			w.flushed.Store(written)
		}
		w.wentOut(before, through)
	}
	if lost {
		w.failed(err)
	}
	if err != nil && !sent && !isErr(err, http.ErrBodyNotAllowed) && !w.streaming.Load() {
		w.x.mu.Lock()
		w.x.resCut = true // the app may stop here
		w.x.mu.Unlock()
	}
	return sent
}

// ReadFrom is what io.Copy calls. net/http's own decides when it sends what, and how much of a source that is longer than
// the Content-Length.
func (w *captureWriter) ReadFrom(src io.Reader) (int64, error) {
	to, ok := w.ResponseWriter.(io.ReaderFrom)
	if !ok {
		return io.Copy(struct{ io.Writer }{w}, src)
	}
	c := &copied{w: w, src: src, before: w.now(), waits: w.flushed.Load() < 0 && w.written.Load() <= headerBuffer}
	n, err := to.ReadFrom(c)
	switch size := len(c.last); {
	case size == 0:
	case isErr(err, http.ErrContentLength): // read to see whether there is more
		w.x.mu.Lock()
		if w.x.resBytes -= size; len(w.x.resBody) > w.x.resBytes {
			w.x.resBody = w.x.resBody[:max(0, w.x.resBytes)]
		}
		w.x.mu.Unlock()
	case err != nil && n < c.n+int64(size):
		c.wrote(int(max(0, n-c.n)), err)
	default: // an error is the source's
		c.wrote(size, nil)
	}
	return n, err
}

// headerBuffer is how much net/http keeps before it makes the headers.
const headerBuffer = 2 << 10

// copied is the source of a copy that net/http makes. More is read only once what was read last has been written.
type copied struct {
	w      *captureWriter
	src    io.Reader
	last   []byte // what was read last
	before moment // as things stood then
	n      int64  // of this copy, written before that
	waits  bool   // net/http collects sniffLen bytes first, to tell the content type
	direct bool   // it has sent what it had by then
}

func (c *copied) Read(p []byte) (int, error) {
	c.wrote(len(c.last), nil)
	n, err := c.src.Read(p)
	if n > 0 {
		c.w.sent(http.StatusOK) // net/http sends its own 200
		c.w.keep(p[:n])
		c.w.sniff(p[:n])
		c.last, c.before = p[:n], c.w.now()
	}
	return n, err
}

func (c *copied) wrote(n int, err error) {
	if c.last != nil {
		c.w.put(len(c.last), n, err, c.before)
		c.n, c.last = c.n+int64(n), nil
	} else if c.direct {
		return
	}
	if err != nil || !c.w.copies || c.waits && c.n < sniffLen {
		return
	}
	if !c.direct && (c.w.overdue.Load() || !c.before.ended && c.w.ctx.Err() != nil && c.w.now().overdue) {
		c.direct = true // net/http could not send what it had, and says so only by ending the request's context
		c.w.overdue.Store(true)
		return
	}
	c.w.x.mu.Lock()
	whole := c.w.whole
	c.w.x.mu.Unlock()
	if !c.direct || whole {
		c.direct = true
		c.w.out(c.before, c.w.written.Load())
	}
}

// Flush supports streaming handlers.
func (w *captureWriter) Flush() { _ = w.FlushError() }

// FlushError tells http.ResponseController when the client is gone.
func (w *captureWriter) FlushError() error {
	before, written := w.now(), w.written.Load()
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if !isErr(err, http.ErrNotSupported) {
		w.sent(http.StatusOK) // net/http sends its own 200
		w.sniffed()
		if err != nil && !w.headSent(before) {
			w.failed(err)
		} else {
			w.out(before, written)
		}
	}
	return err
}

// headSent says whether a write that failed is how HTTP/2 tells that an answer to HEAD is over: once its headers are sent
// nothing more is taken, and the request's context ends.
func (w *captureWriter) headSent(before moment) bool {
	return !w.http1 && w.x.method == http.MethodHead && (!before.ended || w.started.Load())
}

// out notes that the headers and so much of the body have been sent.
func (w *captureWriter) out(before moment, written int64) {
	if before.there {
		w.started.Store(true)
		w.wentOut(before, written > w.flushed.Swap(written)) // with nothing new, nothing was sent
	}
}

// moment is how things stand just before something is sent.
type moment struct {
	there   bool // the client can still get it
	ended   bool // the request's context has
	overdue bool // the deadline for writing has passed
}

func (w *captureWriter) now() moment {
	ended := w.ctx.Err() != nil
	there := w.started.Load() || !ended || w.stopped()
	w.mu.Lock()
	defer w.mu.Unlock()
	deadline := w.deadline
	if !w.http1 {
		deadline = deadline.Add(100 * time.Millisecond) // the server is a little late to end the answer
	}
	return moment{there, ended, !w.deadline.IsZero() && time.Now().After(deadline)}
}

// wentOut corrects the deadlines when some of the answer has been sent, all of it so far when flushed.
func (w *captureWriter) wentOut(before moment, flushed bool) {
	if flushed && before.overdue {
		w.until(&w.deadline, time.Time{}) // someone outside this middleware took it off
	}
	if !w.uploading.Swap(false) {
		return
	}
	// Before the headers net/http reads the rest of the upload, or gives it up: nothing is read by a deadline after that.
	// One that passed meanwhile has ended the context, but the client is still there.
	now := time.Now()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ctx.Err() != nil && (!w.readBy.IsZero() && now.After(w.readBy) ||
		w.readTimeout > 0 && now.After(w.x.startedAt.Add(w.readTimeout-100*time.Millisecond))) { // it began with the headers
		w.slow.Store(true)
	}
	w.readBy = time.Time{}
}

// CloseNotify is there because net/http's own writers have it, and some frameworks call it without asking (gin's Stream).
func (w *captureWriter) CloseNotify() <-chan bool {
	if n, ok := w.ResponseWriter.(interface{ CloseNotify() <-chan bool }); ok {
		return n.CloseNotify()
	}
	return make(chan bool)
}

// failed notes why the connection took no more.
func (w *captureWriter) failed(err error) {
	if isErr(err, os.ErrDeadlineExceeded) || !w.http1 && w.late() {
		w.overdue.Store(true)
	} else {
		w.gone.Store(true)
	}
	w.broke(err)
}

// ended notes how the request ended: what the handler panicked with, if it did, and who broke it off.
func (w *captureWriter) ended(p any) {
	w.sniffed()
	x, err, wrote, gone := w.x, w.ctx.Err(), w.wrote.Load(), w.clientGone()
	w.mu.Lock()
	if w.unwatch != nil {
		w.unwatch()
	}
	w.mu.Unlock()
	x.mu.Lock()
	if !wrote {
		x.status, x.resHeader = http.StatusOK, w.Header().Clone() // net/http sends its own 200
	}
	length := first(x.resHeader, "content-length")
	bodyless := x.method == http.MethodHead || x.status == http.StatusNoContent || x.status == http.StatusNotModified
	x.mu.Unlock()
	all := func(n *atomic.Int64) bool {
		return length == strconv.FormatInt(n.Load(), 10) || bodyless && w.flushed.Load() >= 0
	}
	// It may leave: a closed tab, a stream, a download. One that has had nothing gave up waiting. Without a Content-Length
	// the answer only ends when the handler has returned, so it cannot have had all of it.
	left := func() {
		if !all(&w.written) {
			x.mu.Lock()
			x.clientLeft = true
			x.resCut = x.resCut || x.resBytes > 0
			x.mu.Unlock()
		}
	}
	nothingSent := false
	switch {
	case p != nil && p != http.ErrAbortHandler && !w.saysGone(p):
		x.setFailure(failure{"exception", fmt.Sprint(p), appFrames(3)}, true)
		if gone && w.started.Load() {
			left()
		}
		if nothingSent = gone && !w.started.Load(); !wrote {
			x.mu.Lock()
			x.status, x.resHeader = http.StatusInternalServerError, nil
			x.mu.Unlock()
		}
	case errors.Is(err, context.DeadlineExceeded) && !w.overdue.Load():
		if !w.streaming.Load() {
			x.endedWith("timeout", "the request's deadline passed before the handler returned")
		}
		nothingSent = !wrote || buffers(w.ResponseWriter) // whoever set the deadline answers
	// A passed deadline cost nothing when all was sent (HTTP/2 still has to say so), or when nothing was being sent until
	// the client left: a stream can set one for each of its events. Over HTTP/2 the context would end with the deadline.
	case w.overdue.Load() || w.late() && !(w.http1 && (all(&w.flushed) || gone && w.started.Load())):
		x.endedWith("timeout", "the server's write deadline passed before the response finished")
		nothingSent = !w.started.Load()
	case !gone:
		if p != nil {
			f := failure{"exception", "the app closed the connection before the response finished", nil}
			logged := x.logged()
			if logged != nil {
				f.message, f.frames = f.message+": "+logged.message, logged.frames
			}
			x.setFailure(f, logged != nil)
			nothingSent = !wrote
		}
	case w.started.Load():
		left()
	default:
		x.endedWith("timeout", "client closed the connection before the response started")
		nothingSent = true
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if nothingSent {
		x.status, x.resHeader, x.resBody, x.resBytes, x.resCut, x.sniffedType = 0, nil, nil, 0, false, ""
	} else if p != nil {
		x.resCut = x.resCut || x.resBytes > 0 // net/http cuts the connection
	}
}

// Hijack supports WebSocket upgrades; upgraded connections are not captured (reported as a gap).
func (w *captureWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buf, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	w.s.exporter.noteDrop("unsupported_upgrade", 1)
	w.sniffing = false
	w.streaming.Store(true)
	w.wrote.Store(true)
	w.started.Store(true)
	w.until(&w.deadline, time.Time{}) // net/http takes its deadlines off
	w.until(&w.readBy, time.Time{})
	return conn, buf, nil
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *captureWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
