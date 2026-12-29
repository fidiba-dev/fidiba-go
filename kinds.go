package fidiba

// Per-kind payload codecs (spec/wire-format.md payload shapes; algorithms.md 2 and 8). Core stays kind-agnostic: it
// asks the codec to redact payloads and compute keys.

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"unicode/utf8"
)

// SQLRequest is a statement with its parameters. Rows, when set, is data the statement loads (COPY), by the names in
// Columns: it is recorded as the parameters, redacted by column.
type SQLRequest struct {
	SQL     string
	Params  []any
	Columns []string
	Rows    [][]any

	dialect string // of the driver, where it is known
}

// SQLResponse is the result of a statement.
type SQLResponse struct {
	Columns []string
	// Types are the columns' database types, when the client needs them to read the recorded rows again.
	Types    []string
	Rows     [][]any
	RowCount *int64
	// LastInsertID is set for executions whose driver reports it (MySQL, SQLite).
	LastInsertID *int64
	Command      string
	Truncated    bool // more rows (or result sets) than were recorded
}

type httpRequest struct {
	Method    string
	URL       string
	Header    map[string][]string
	Body      []byte
	Truncated bool // Body is only the start of what was sent: cut at the size cap, or its stream failed
}

type httpResponse struct {
	Status    int
	Header    map[string][]string
	Body      []byte
	Truncated bool // as on httpRequest; also when the app did not read it to the end
}

// CacheRequest is a command sent to a cache, with its arguments.
type CacheRequest struct {
	Command string
	Args    []any
}

// commandWord is a command's word in upper case: a string, or its bytes, which some clients send.
func commandWord(a any) string {
	switch x := a.(type) {
	case string:
		return strings.ToUpper(x)
	case []byte:
		if len(x) < 64 {
			return strings.ToUpper(string(x))
		}
	}
	return ""
}

// plainArgs is how many of the first arguments are no credential: all of them but for AUTH and its like (8.5a).
func (q CacheRequest) plainArgs() int {
	words := strings.Split(strings.ToUpper(q.Command), " ")
	all := slices.Clone(words)
	for _, a := range q.Args[:min(64, len(q.Args))] {
		all = append(all, commandWord(a))
	}
	from := -1
	switch {
	case all[0] == "AUTH":
		from = 1
	case all[0] == "HELLO" || all[0] == "MIGRATE":
		if i := slices.IndexFunc(all, func(w string) bool { return w == "AUTH" || w == "AUTH2" }); i >= 0 {
			from = i + 1
		}
	case len(all) > 1 && (all[0] == "CONFIG" && all[1] == "SET" || all[0] == "ACL" && all[1] == "SETUSER" || all[0] == "SENTINEL" && all[1] == "SET"):
		from = 3
	}
	if from < 0 {
		return len(q.Args)
	}
	return min(len(q.Args), max(0, from-len(words)))
}

type kindCodec interface {
	redactRequest(r *Redactor, raw any) any
	redactResponse(r *Redactor, raw, req any) (any, error)
	// wireKeyOf computes the match key of a redacted (wire) request; stored is the key the plugin gave, if any.
	// m is the match-key masker (algorithms.md 2.5): the key's inputs are masked with it, so raw values and their
	// pseudonyms give the same key.
	wireKeyOf(wire any, stored string, m *Redactor) string
}

func codecFor(kind string) kindCodec {
	switch kind {
	case "sql":
		return sqlCodec{}
	case "http_out":
		return httpCodec{}
	case "cache":
		return cacheCodec{}
	case "clock", "random", "id":
		return ndCodec{}
	}
	return genericCodec{}
}

func objGet(v any, k string) any {
	if o, ok := v.(*Object); ok {
		return o.Vals[k]
	}
	return nil
}

func objStr(v any, k string) string {
	s, _ := objGet(v, k).(string)
	return s
}

// payloadCodec redacts an effect's request and response: custom calls carry the caller's payload, so JSON.
func payloadCodec(kind string, custom bool, request any) kindCodec {
	if custom {
		if _, ok := request.(SQLRequest); ok {
			return customSQLCodec{}
		}
		return genericCodec{}
	}
	return codecFor(kind)
}

// customSQLCodec: a CallDependency call with a SQL-shaped payload. The request gets the SQL codec (literals
// stripped); the response is the caller's own value, so it stays generic JSON.
type customSQLCodec struct{ genericCodec }

func (customSQLCodec) redactRequest(r *Redactor, raw any) any {
	return sqlCodec{}.redactRequest(r, raw)
}

// replayKey is the key a live call is matched by in replay: the kind codec's key over the request redacted by the
// replay redactor, so secrets in URLs, headers or bodies agree with the recording (algorithms.md 2).
func replayKey(r *Redactor, kind string, request any, key string, custom bool) (out string) {
	stored := key
	if stored != "" {
		stored = r.ScanString(stored)
	}
	defer func() {
		if recover() != nil {
			out = r.masker().scanString(stored, false)
		}
	}()
	var wire any
	if request != nil {
		wire = payloadCodec(kind, custom, request).redactRequest(r, called(request))
	}
	return codecFor(kind).wireKeyOf(wire, stored, r.masker())
}

// wireKey is the match key of a recorded effect (recomputed from its stored request; algorithms.md 2).
func wireKey(e recordedEffect, m *Redactor) string {
	var req any
	if len(e.Request) > 0 {
		if v, err := parseJSON(e.Request); err == nil {
			req = v
		}
	}
	defer func() { _ = recover() }()
	return codecFor(e.Kind).wireKeyOf(req, e.Key, m)
}

type sqlCodec struct{}

func (sqlCodec) redactRequest(r *Redactor, raw any) any {
	q := raw.(SQLRequest)
	o := &Object{}
	o.Set("sql", r.scanCode(SQLKey(q.SQL))) // keys are never cut at the pattern cap (replay must agree)
	if q.Rows != nil {
		rows := make([][]any, len(q.Rows))
		for i, row := range q.Rows {
			rows[i] = encodeSQLValue(row).([]any)
		}
		redacted, err := r.RedactRows(q.Columns, rows)
		if err != nil {
			panic(err) // recorded as a request that could not be redacted
		}
		params := make([]any, len(redacted))
		for i, row := range redacted {
			params[i] = row
		}
		o.Set("params", params)
	} else if q.Params != nil {
		o.Set("params", r.RedactSQLParams(q.SQL, encodeSQLValue(q.Params)))
	}
	return o
}

func (sqlCodec) redactResponse(r *Redactor, raw, req any) (any, error) {
	res := raw.(SQLResponse)
	o := &Object{}
	cols := make([]any, len(res.Columns))
	for i, c := range res.Columns {
		col := &Object{}
		col.Set("name", c)
		if i < len(res.Types) {
			col.Set("type", res.Types[i])
		}
		cols[i] = col
	}
	o.Set("columns", cols)
	enc := make([][]any, len(res.Rows))
	for i, row := range res.Rows {
		enc[i] = encodeSQLValue(row).([]any)
	}
	rows, err := r.RedactRows(res.Columns, enc)
	if err != nil {
		return nil, err
	}
	ra := make([]any, len(rows))
	for i, row := range rows {
		ra[i] = row
	}
	o.Set("rows", ra)
	if res.RowCount != nil {
		o.Set("row_count", encodeValue(*res.RowCount))
	}
	if res.LastInsertID != nil {
		o.Set("last_insert_id", encodeValue(*res.LastInsertID))
	}
	if res.Command != "" {
		o.Set("command", res.Command)
	}
	if res.Truncated {
		o.Set("truncated", true)
	}
	return o, nil
}

func (sqlCodec) wireKeyOf(wire any, stored string, m *Redactor) string {
	if _, ok := objGet(wire, "sql").(string); !ok && stored != "" {
		return m.scanString(stored, false) // a custom call (CallDependency) with its own payload: the caller's key
	}
	return m.scanCode(SQLKey(objStr(wire, "sql")))
}

type httpCodec struct{}

func httpWire(r *Redactor, o *Object, header map[string][]string, body []byte, truncated bool) {
	o.Set("headers", encodeHeaders(r.RedactHeaders(header)))
	if len(body) > 0 {
		b, dropped := r.RedactEncodedBody(body, first(header, "content-type"), first(header, "content-encoding"), truncated)
		if dropped != "" {
			o.Set("body_dropped", dropped)
		} else if len(b) > 0 {
			o.Set("body", base64.StdEncoding.EncodeToString(b))
		}
		if dropped != "" {
			return
		}
	}
	if truncated {
		o.Set("body_truncated", true)
	}
}

func encodeHeaders(h map[string][]string) *Object {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	o := &Object{}
	for _, k := range sortStrings(keys) {
		vals := make([]any, len(h[k]))
		for i, v := range h[k] {
			vals[i] = v
		}
		o.Set(k, vals)
	}
	return o
}

func sortStrings(s []string) []string {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
	return s
}

func (httpCodec) redactRequest(r *Redactor, raw any) any {
	q := raw.(httpRequest)
	o := &Object{}
	o.Set("method", strings.ToUpper(q.Method))
	o.Set("url", r.RedactURL(q.URL))
	httpWire(r, o, q.Header, q.Body, q.Truncated)
	return o
}

func (httpCodec) redactResponse(r *Redactor, raw, req any) (any, error) {
	s := raw.(httpResponse)
	o := &Object{}
	o.Set("status", encodeValue(s.Status))
	httpWire(r, o, s.Header, s.Body, s.Truncated)
	return o, nil
}

func (httpCodec) wireKeyOf(wire any, stored string, m *Redactor) string {
	if _, ok := objGet(wire, "url").(string); !ok && stored != "" {
		return m.scanString(stored, false)
	}
	method := objStr(wire, "method")
	if method == "" {
		method = "GET"
	}
	var body []byte
	if b := objStr(wire, "body"); b != "" {
		body, _ = base64.StdEncoding.DecodeString(b)
	}
	if len(body) > 0 {
		// The wire body is already decoded (8.3), so the recorded content-encoding is not applied again.
		ct, _ := objGet(objGet(wire, "headers"), "content-type").([]any)
		var ctype string
		if len(ct) > 0 {
			ctype, _ = ct[0].(string)
		}
		if mb, dropped := m.RedactEncodedBody(body, ctype, "", false); dropped != "" {
			body = nil
		} else {
			body = mb
		}
	}
	return HTTPKey(method, m.RedactURL(objStr(wire, "url")), body)
}

type cacheCodec struct{}

func (cacheCodec) redactRequest(r *Redactor, raw any) any {
	q := raw.(CacheRequest)
	o := &Object{}
	o.Set("command", q.Command)
	plain := q.plainArgs()
	raws := encodeValue(q.Args[:plain:plain])
	args, _ := r.RedactJSON(raws).([]any)
	switch strings.ToUpper(q.Command) {
	case "HSET", "HMSET", "HSETNX", "HSETEX", "XADD": // the last arguments are fields, each followed by its value (8.5b)
		fieldPairs(r, raws, args, 1)
	}
	for range q.Args[plain:] {
		args = append(args, "[secret:auth]")
	}
	o.Set("args", args)
	return o
}

func (cacheCodec) redactResponse(r *Redactor, raw, req any) (any, error) {
	q, _ := called(req).(CacheRequest)
	v := encodeValue(raw)
	out := r.RedactJSON(v)
	list, _ := v.([]any)
	outs, _ := out.([]any)
	option := func(name string) bool {
		return slices.ContainsFunc(q.Args, func(a any) bool { return commandWord(a) == name })
	}
	switch cmd := strings.ToUpper(q.Command); cmd {
	case "HGET":
		if len(q.Args) > 1 {
			return byField(r, encodeValue(q.Args[1]), v, out), nil
		}
	case "HMGET", "HGETDEL", "HGETEX": // the last arguments name the fields
		if len(list) <= len(q.Args) {
			for i, name := range q.Args[len(q.Args)-len(list):] {
				outs[i] = byField(r, encodeValue(name), list[i], outs[i])
			}
		}
	case "HGETALL":
		fieldPairs(r, v, out, 0)
	case "HRANDFIELD":
		if option("WITHVALUES") {
			fieldPairs(r, v, out, 0)
		}
	case "HSCAN":
		if !option("NOVALUES") {
			for i := range list {
				fieldPairs(r, list[i], outs[i], 0)
			}
		}
	case "XRANGE", "XREVRANGE", "XREAD", "XREADGROUP", "XCLAIM", "XAUTOCLAIM":
		entryFields(r, v, out, 0)
	}
	return out, nil
}

// textOf is bytes in their wire form as the text they hold, or as base64 when they hold none, and anything else as it
// is.
func textOf(v any) any {
	s, ok := objGet(v, "$b64").(string)
	if !ok {
		return v
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && utf8.Valid(b) {
		return string(b)
	}
	return s
}

// byField is a value under the name of its field, a string or bytes of text; or redacted when the name is neither.
func byField(r *Redactor, name, v, redacted any) any {
	if v == nil {
		return nil // there is no such field
	}
	if o, ok := name.(*Object); ok {
		b, err := base64.StdEncoding.DecodeString(objStr(o, "$b64"))
		if err != nil || len(b) == 0 || !utf8.Valid(b) {
			return redacted
		}
		name = string(b)
	}
	if s, ok := name.(string); ok {
		return r.RedactField(s, v, false)
	}
	return redacted
}

// fieldPairs gives out, the redacted array v, the values of the fields it holds: f, v, f, v; or [f, v], [f, v].
func fieldPairs(r *Redactor, v, out any, from int) {
	list, _ := v.([]any)
	outs, _ := out.([]any)
	if len(list) == 0 || len(outs) != len(list) {
		return
	}
	pair := func(e any) bool { p, _ := e.([]any); return len(p) == 2 }
	if !slices.ContainsFunc(list, func(e any) bool { return !pair(e) }) {
		for i := range list {
			fieldPairs(r, list[i], outs[i], 0)
		}
		return
	}
	for i := len(list) - 2; i >= from; i -= 2 {
		outs[i+1] = byField(r, list[i], list[i+1], outs[i+1])
	}
}

// entryFields does the same for each stream entry in v, however deep: [id, [f, v, ...]].
func entryFields(r *Redactor, v, out any, depth int) {
	if depth > 8 {
		return
	}
	isList := func(e any) bool { _, ok := e.([]any); return ok }
	switch x := v.(type) {
	case []any:
		outs, _ := out.([]any)
		if len(outs) != len(x) {
			return
		}
		if len(x) == 2 && !isList(x[0]) && isList(x[1]) && !slices.ContainsFunc(x[1].([]any), isList) {
			fieldPairs(r, x[1], outs[1], 0)
			return
		}
		for i := range x {
			entryFields(r, x[i], outs[i], depth+1)
		}
	case *Object:
		o, _ := out.(*Object)
		if o == nil {
			return
		}
		// A map's keys were scanned (8.1), and two of them can have become one, whose value is the last one's.
		raws := map[string]any{}
		for _, k := range x.Keys {
			raws[r.ScanString(k)] = x.Vals[k]
		}
		for k, e := range raws {
			entryFields(r, e, o.Vals[k], depth+1)
		}
	}
}

func (cacheCodec) wireKeyOf(wire any, stored string, m *Redactor) string {
	if _, ok := objGet(wire, "command").(string); !ok && stored != "" {
		return m.scanString(stored, false)
	}
	args, _ := objGet(wire, "args").([]any)
	if len(args) > 0 {
		// The key reads only the first argument (2.3), so only that one is masked.
		args = []any{m.RedactJSON(textOf(args[0]))}
	}
	return CacheKey(objStr(wire, "command"), args)
}

type ndCodec struct{}

func (ndCodec) redactRequest(r *Redactor, raw any) any                { return raw }
func (ndCodec) redactResponse(r *Redactor, raw, req any) (any, error) { return encodeValue(raw), nil }
func (ndCodec) wireKeyOf(wire any, stored string, m *Redactor) string { return stored }

// genericCodec: grpc_out, message, log_error, and the payloads of every CallDependency call whatever its kind
// (the key still comes from the kind's codec, which falls back to the caller's key; algorithms.md 2).
type genericCodec struct{}

func (genericCodec) redactRequest(r *Redactor, raw any) any { return r.RedactJSON(encodeValue(raw)) }
func (genericCodec) redactResponse(r *Redactor, raw, req any) (any, error) {
	return r.RedactJSON(encodeValue(raw)), nil
}
func (genericCodec) wireKeyOf(wire any, stored string, m *Redactor) string {
	return m.scanString(stored, false)
}

// recordedResponse parses a recorded wire response (key order and number text kept).
func recordedResponse(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	v, err := parseJSON(raw)
	if err != nil {
		return nil
	}
	return v
}
