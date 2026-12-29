package fidiba

import (
	"cmp"
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

// call is one dependency call in progress. A nil *call means pass through: no capture, no replay.
type call struct {
	s       *sdkState
	x       *exchange
	eff     *rawEffect
	start   time.Time
	replay  bool
	outside bool // answered without being an effect (session.go): eff and x are nil
	rec     *recordedEffect
}

// beginCall plans a dependency call. key is the match key of the live call (unredacted; algorithms.md 2).
// request is the raw payload for the kind codec. In replay mode inside a replayed request the live call must not be
// made: use c.recorded() instead.
func beginCall(ctx context.Context, kind, target, key string, request any, shapeKey string) *call {
	return beginCallAs(ctx, kind, target, key, request, shapeKey, false)
}

// beginCallAs is beginCall; custom marks a CallDependency call (payloads redacted as JSON).
func beginCallAs(ctx context.Context, kind, target, key string, request any, shapeKey string, custom bool) *call {
	s, x := active(ctx)
	if s == nil {
		return nil
	}
	if s.cfg.mode == ModeReplay && !custom {
		if c := s.aside(x, kind, target, request); c != nil {
			return c
		}
	}
	if x == nil {
		return nil
	}
	if shapeKey == "" {
		shapeKey = key
	}
	if s.cfg.mode == ModeReplay {
		if x.replay == nil || x.replay.exchangeID == "" {
			return nil // a request that names no recording, such as a health check
		}
		key = replayKey(x.replayRedactor(s.red()), kind, request, key, custom)
		x.mu.Lock()
		rec := x.replay.take(kind, key)
		x.mu.Unlock()
		eff := x.addEffect(&rawEffect{kind: kind, target: target, key: key, request: request, shapeKey: shapeKey, responseIn: true, custom: custom})
		c := &call{s: s, x: x, eff: eff, replay: true, rec: rec}
		if rec == nil {
			x.mu.Lock()
			x.noteUnmatched(kind, key, eff.seq)
			x.mu.Unlock()
			eff.err = "new_dependency_call"
		} else {
			if len(rec.Response) > 0 && string(rec.Response) != "null" {
				eff.response = rec.Response
			}
			eff.err = rec.failure()
		}
		return c
	}
	eff := x.addEffect(&rawEffect{kind: kind, target: target, key: key, request: request, shapeKey: shapeKey, custom: custom})
	return &call{s: s, x: x, eff: eff, start: time.Now()}
}

// replaying reports whether the call must be answered from the recording (the live call must not run).
func (c *call) replaying() bool { return c != nil && c.replay }

// recorded returns the recorded wire response, or the error to return to the app (unmatched call or the recorded
// error).
func (c *call) recorded() (any, error) {
	if c.rec == nil {
		return nil, &UnmatchedCallError{Kind: c.eff.kind, Key: c.eff.key}
	}
	if e := c.rec.failure(); e != "" {
		return nil, c.rec.err(e)
	}
	return recordedResponse(c.rec.Response), nil
}

// identities are errors that apps, or database/sql, compare by identity.
var identities = []error{context.DeadlineExceeded, context.Canceled, driver.ErrBadConn, io.EOF, io.ErrUnexpectedEOF}

// wrapped is a recorded error that wraps one of them.
type wrapped struct {
	text string
	err  error
}

func (w wrapped) Error() string { return w.text }
func (w wrapped) Unwrap() error { return w.err }

// err is the recorded error with that text.
func (e *recordedEffect) err(text string) error {
	if err := replayedError(text); e.ErrorName != timeoutName || errors.Unwrap(err) != nil {
		return err
	}
	return timeout(text)
}

// replayedError is a recorded error, as the app compares it.
func replayedError(text string) error {
	for _, err := range identities {
		if text == err.Error() {
			return err
		}
		if strings.HasSuffix(text, ": "+err.Error()) {
			return wrapped{text, err}
		}
	}
	if strings.HasSuffix(text, "i/o timeout") {
		return timeout(text)
	}
	return errors.New(text)
}

// timeoutName marks an error that says it is a timeout (net.Error) by more than its text.
const timeoutName = "timeout"

// timeout is a recorded timeout of the network (net.Error).
type timeout string

func (t timeout) Error() string { return string(t) }
func (timeout) Timeout() bool   { return true }
func (timeout) Temporary() bool { return true }
func (timeout) Unwrap() error   { return os.ErrDeadlineExceeded }

func timedOut(err error) bool {
	defer func() { _ = recover() }() // an error's own Unwrap can panic
	var e net.Error
	return errors.As(err, &e) && e.Timeout()
}

// end completes a recorded call. response may be a func() any, evaluated only if the exchange is sent.
func (c *call) end(response any, err error) {
	if c == nil || c.replay {
		return
	}
	var text string
	var late bool
	if err != nil { // before the lock: its methods are the app's own, and can take time or make calls
		text = cmp.Or(errorText(err), "error") // a call without a text would read as one that did not fail
		late = replayedError(text) != err && timedOut(err)
	}
	c.x.mu.Lock()
	defer c.x.mu.Unlock()
	if c.x.released {
		return // it finished after its exchange was processed
	}
	c.eff.durationMS = float64(time.Since(c.start).Microseconds()) / 1000
	c.eff.hasDur = true
	if err != nil {
		if c.eff.err = text; late {
			c.eff.errName = timeoutName
		}
	} else {
		c.eff.response = response
	}
}

// CallOptions describes a custom dependency for CallDependency.
type CallOptions[T any] struct {
	// Kind of the effect: "grpc_out", "message", "sql", "cache", "http_out" or another kind of the schema.
	// Default "message".
	Kind string
	// Target is the database, host, topic or address. It is redacted when exported like any text (secrets, personal
	// data, userinfo) and cut at a secret name=value pair and at its first ? or #: algorithms.md section 2 "Custom call
	// targets".
	Target string
	// Request is the payload recorded for the call, redacted as JSON whatever the kind. Default {"key": key}.
	Request any
	// ToResponse turns the live result into the recorded payload. Default: the result itself.
	ToResponse func(T) any
	// FromRecorded builds the result in replay mode from the recorded payload (JSON values: *Object, []any,
	// json.Number, string, bool, nil). Required for replay.
	FromRecorded func(recorded any) (T, error)
}

// CallDependency records or replays one call to a dependency the SDK has no plugin for. key is the match key:
// calls are matched in replay by kind, order and key, so give a stable, normalised key (no IDs or timestamps).
// In replay mode, run is not called inside a replayed request.
func CallDependency[T any](ctx context.Context, key string, opts CallOptions[T], run func() (T, error)) (T, error) {
	kind := opts.Kind
	if kind == "" {
		kind = "message"
	}
	req := opts.Request
	if req == nil {
		req = map[string]any{"key": key}
	}
	if m, ok := req.(map[string]any); ok && kind == "sql" {
		// A SQL-shaped payload gets the SQL codec, like the plugins: literals stripped, parameters mapped to columns.
		if q, ok := m["sql"].(string); ok {
			params, _ := m["params"].([]any)
			req = SQLRequest{SQL: q, Params: params} // the response stays the caller's own value (generic JSON)
		}
	}
	if Captured(ctx) {
		req = snapshot(req)
	}
	c := beginCallAs(ctx, kind, opts.Target, key, req, key, true)
	if c != nil && !c.replay {
		c.x.mu.Lock()
		if !c.s.reserve(c.x, sizeOf(req)) {
			c.eff.request = NotKept
		}
		c.x.mu.Unlock()
	}
	if c.replaying() {
		var zero T
		rec, err := c.recorded()
		if err != nil {
			return zero, err
		}
		if opts.FromRecorded == nil {
			return zero, errors.New("fidiba: no FromRecorded for " + kind + " " + key)
		}
		return opts.FromRecorded(rec)
	}
	v, err := run()
	if c != nil {
		if err != nil {
			c.end(nil, err)
		} else if opts.ToResponse != nil {
			c.end(c.keep(opts.ToResponse(v)), nil)
		} else {
			c.end(c.keep(v), nil)
		}
	}
	return v, err
}

// snapshot is v as it is now: it is recorded once the request has ended, and the app may change it until then.
func snapshot(v any) (out any) {
	defer func() {
		if recover() != nil { // a method of the app's own type
			out = "[unencodable]"
		}
	}()
	switch x := v.(type) {
	case nil, string, bool, json.Number, func() any,
		int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, time.Time:
		return v
	case []byte:
		return slices.Clone(x)
	case SQLRequest:
		x.Params = slices.Clone(x.Params)
		for i, p := range x.Params {
			x.Params[i] = snapshot(p)
		}
		return x
	}
	return encodeValue(v)
}

// keep is a snapshot of a response, when there is room for it.
func (c *call) keep(v any) any {
	v = snapshot(v)
	c.x.mu.Lock()
	defer c.x.mu.Unlock()
	if !c.s.reserve(c.x, sizeOf(v)) {
		return NotKept
	}
	return v
}

// sizeOf is about how many bytes a snapshot holds.
func sizeOf(v any) int {
	n := 16
	switch x := v.(type) {
	case string:
		n += len(x)
	case []byte:
		n += len(x)
	case []any:
		for _, e := range x {
			n += sizeOf(e)
		}
	case *Object:
		for k, e := range x.Vals {
			n += 16 + len(k) + sizeOf(e)
		}
	case SQLRequest:
		n += len(x.SQL)
		for _, p := range x.Params {
			n += sizeOf(p)
		}
	}
	return n
}
