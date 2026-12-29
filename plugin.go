package fidiba

// The hooks client integrations are built on (fidibapgx, fidibaredis, fidibagrpc): one Call per dependency call. An app
// with a client none of them covers uses CallDependency.

import (
	"context"
	"encoding/json"
	"slices"
)

// CallStart describes a dependency call about to be made.
type CallStart struct {
	Kind   string // "sql", "cache", "grpc_out", ...
	Target string // the database, host or address; never credentials
	// Request is an SQLRequest, a CacheRequest or any JSON value; or a func returning one, called once the exchange
	// is processed, for a request that is not whole yet.
	Request any
	// Key is what replay matches the call by. Default for an SQLRequest or a CacheRequest: its key (spec/algorithms.md
	// section 2).
	Key string
	// Shape is the call's part of the request's fingerprint. Default: Key.
	Shape string
}

// Call is one dependency call in progress. Outside a captured request, StartCall returns nil, on which every method
// may be called and does nothing.
type Call struct {
	c *call
	// unnamed: there was no room for the arguments of a cache command, which can name what is in its reply ("HGET u
	// password"). Without them the reply cannot be redacted, so it is not kept.
	unnamed bool
}

// NotKept, returned by a request or response func, says that payload was too large to keep.
var NotKept any = notKept("truncated")

// MaxArgument is the size of the longest argument that is recorded; TooLong is recorded in place of a longer one.
const (
	MaxArgument = 256 << 10
	TooLong     = "[redacted:too_long]"
)

// StartCall starts a call. When the result is Replaying, the live call must not be made: answer with what is recorded.
func StartCall(ctx context.Context, o CallStart) *Call {
	o.Request, _ = shortArgs(o.Request, MaxArgument) // in a replay as well, so that both record the same
	switch q := o.Request.(type) {
	case SQLRequest:
		if o.Key == "" {
			o.Key = SQLKey(q.SQL)
		}
	case CacheRequest:
		if o.Key == "" {
			o.Key = CacheKey(q.Command, q.Args)
			if o.Shape == "" {
				o.Shape = CacheShapeKey(q.Command, q.Args)
			}
		}
	}
	c := beginCall(ctx, o.Kind, o.Target, o.Key, o.Request, o.Shape)
	if c == nil {
		return nil
	}
	out := &Call{c: c}
	if !c.replay {
		_, size := shortArgs(o.Request, MaxArgument)
		c.x.mu.Lock()
		if size > 0 && !c.s.reserve(c.x, size) {
			c.eff.request, _ = shortArgs(o.Request, 0)
			_, out.unnamed = o.Request.(CacheRequest)
		}
		c.x.mu.Unlock()
	}
	return out
}

// shortArgs is a request without the texts and bytes longer than limit among its arguments, and about how many bytes
// the others hold. The first argument of a cache command stays when there is no room for any: its key is made of it.
func shortArgs(request any, limit int) (any, int) {
	var args []any
	first := 0
	switch q := request.(type) {
	case SQLRequest:
		args = q.Params
	case CacheRequest:
		args = q.Args
		if limit == 0 {
			first = 1
		}
	}
	size, cloned := 0, false
	for i := first; i < len(args); i++ {
		n := 0
		switch x := args[i].(type) {
		case string:
			n = len(x)
		case []byte:
			n = len(x)
		case json.RawMessage:
			n = len(x)
		}
		if n <= limit {
			size += n
			continue
		}
		if !cloned { // the caller's own
			args, cloned = slices.Clone(args), true
		}
		args[i] = TooLong
	}
	if cloned {
		switch q := request.(type) {
		case SQLRequest:
			q.Params = args
			request = q
		case CacheRequest:
			q.Args = args
			request = q
		}
	}
	return request, size
}

// Captured reports whether a call made with ctx may be recorded or replayed. Preparing a CallStart can wait for it.
func Captured(ctx context.Context) bool {
	s, x := active(ctx)
	return x != nil || s != nil && s.cfg.mode == ModeReplay
}

// InReplay reports whether database and cache calls are answered without their server: from the recording for a
// replayed request, else as empty.
func InReplay(ctx context.Context) bool { return inReplay(ctx) }

// Replaying reports whether the call must be answered from the recording.
func (c *Call) Replaying() bool { return c != nil && c.c.replaying() }

// Outside reports whether a Replaying call belongs to no replayed request (the app is starting, or a worker is polling),
// so its answer is an empty one.
func (c *Call) Outside() bool { return c != nil && c.c.outside }

// Recorded is the recorded response as JSON, or the error the app is to get: the recorded one, by its text, or an
// *UnmatchedCallError for a call the recording does not have. A call that failed part-way has both. A response that
// was too large to record is an error too.
func (c *Call) Recorded() (json.RawMessage, error) {
	if c == nil {
		return nil, nil
	}
	if _, err := c.c.recorded(); err != nil {
		if c.c.rec == nil {
			return nil, err
		}
		return c.c.rec.Response, err
	}
	return c.c.rec.Response, nil
}

// RecordedSQL is Recorded for the response of an SQLRequest. Values are nil, bool, int64, float64, string, []byte,
// time.Time, or a json.RawMessage for an object, an array or any value of a json or jsonb column.
func (c *Call) RecordedSQL() (*SQLResponse, error) {
	raw, err := c.Recorded()
	rec, _ := recordedResponse(raw).(*Object)
	if rec == nil {
		if err == nil {
			rec = &Object{}
		} else {
			return nil, err
		}
	}
	out := &SQLResponse{Command: objStr(rec, "command")}
	out.Truncated, _ = objGet(rec, "truncated").(bool)
	columns, _ := objGet(rec, "columns").([]any)
	for _, col := range columns {
		out.Columns = append(out.Columns, objStr(col, "name"))
		out.Types = append(out.Types, objStr(col, "type"))
	}
	rows, _ := objGet(rec, "rows").([]any)
	for _, row := range rows {
		cells, _ := row.([]any)
		vals := make([]any, len(cells))
		for i, v := range cells {
			if v != nil && i < len(out.Types) && (out.Types[i] == "json" || out.Types[i] == "jsonb") {
				vals[i] = json.RawMessage(jsonString(v)) // as it is: it can look like one of the forms decodeValue reads
				continue
			}
			vals[i] = decodeValue(v)
			switch vals[i].(type) {
			case *Object, []any:
				vals[i] = json.RawMessage(jsonString(vals[i]))
			}
		}
		out.Rows = append(out.Rows, vals)
	}
	if n, ok := decodeValue(objGet(rec, "row_count")).(int64); ok {
		out.RowCount = &n
	}
	if n, ok := decodeValue(objGet(rec, "last_insert_id")).(int64); ok {
		out.LastInsertID = &n
	}
	return out, err
}

// Keep asks for room to hold n more bytes of the call's payloads. When it is false they must not be kept, and the
// response func returns NotKept.
func (c *Call) Keep(n int) bool {
	if c == nil {
		return false
	}
	c.c.x.mu.Lock()
	defer c.c.x.mu.Unlock()
	return c.c.s.reserve(c.c.x, n)
}

// End completes the call with its response or its error; an error leaves the response of an earlier End. The response is
// an SQLResponse, any JSON value, or a func returning one, called only if the exchange is sent or waits for the first settings; the app must not be able
// to change what it reads. A call whose response comes in parts may be ended again.
func (c *Call) End(response any, err error) {
	if c == nil {
		return
	}
	if c.unnamed && err == nil {
		response = NotKept
	}
	c.c.end(response, err)
}
