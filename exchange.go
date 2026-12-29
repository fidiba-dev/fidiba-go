package fidiba

// Per-request state carried in context.Context, the replay cursor, and the wire types (spec/recording.schema.json).

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// MarshalJSON writes the object with its key order.
func (o *Object) MarshalJSON() ([]byte, error) { return []byte(jsonString(o)), nil }

// UnmarshalJSON keeps key order and number text.
func (o *Object) UnmarshalJSON(data []byte) error {
	v, err := parseJSON(data)
	if err != nil {
		return err
	}
	x, ok := v.(*Object)
	if !ok {
		return fmt.Errorf("fidiba: not a JSON object")
	}
	*o = *x
	return nil
}

// Wire types (spec/recording.schema.json, schema_version 1).

type wireHTTP struct {
	Method      string              `json:"method,omitempty"`
	URL         string              `json:"url,omitempty"`
	Route       string              `json:"route,omitempty"`
	Status      int                 `json:"status,omitempty"`
	Headers     map[string][]string `json:"headers,omitempty"`
	Body        string              `json:"body,omitempty"`
	BodyDropped string              `json:"body_dropped,omitempty"`
	// BodyTruncated: the body is only the start of what was sent.
	BodyTruncated bool `json:"body_truncated,omitempty"`
}

type wireEffect struct {
	Seq        int      `json:"seq"`
	Kind       string   `json:"kind"`
	Target     string   `json:"target,omitempty"`
	Key        string   `json:"key,omitempty"`
	Request    any      `json:"request,omitempty"`
	Response   any      `json:"response,omitempty"`
	Error      string   `json:"error,omitempty"`
	ErrorName  string   `json:"error_name,omitempty"`
	Dropped    string   `json:"dropped,omitempty"`
	DurationMS *float64 `json:"duration_ms,omitempty"`
}

type wireFailure struct {
	Kind    string   `json:"kind"`
	Message string   `json:"message,omitempty"`
	Frames  []string `json:"frames,omitempty"`
}

type wireUnmatched struct {
	Seq    int    `json:"seq"`
	Kind   string `json:"kind"`
	Key    string `json:"key"`
	Reason string `json:"reason"`
}

type wireExchange struct {
	SchemaVersion          int              `json:"schema_version"`
	AlgorithmsVersion      int              `json:"algorithms_version"`
	ExchangeID             string           `json:"exchange_id"`
	TraceID                string           `json:"trace_id"`
	SessionID              string           `json:"session_id,omitempty"`
	Service                string           `json:"service"`
	Env                    string           `json:"env,omitempty"`
	CommitSHA              string           `json:"commit_sha,omitempty"`
	RedactionPolicyVersion string           `json:"redaction_policy_version"`
	PseudonymKeyVersion    string           `json:"pseudonym_key_version,omitempty"`
	Fingerprint            string           `json:"fingerprint,omitempty"`
	SendReason             string           `json:"send_reason,omitempty"`
	StartedAt              string           `json:"started_at"`
	DurationMS             float64          `json:"duration_ms"`
	Request                wireHTTP         `json:"request"`
	Response               wireHTTP         `json:"response"`
	Effects                []wireEffect     `json:"effects"`
	Failure                *wireFailure     `json:"failure,omitempty"`
	Truncated              bool             `json:"truncated,omitempty"`
	Unmatched              *[]wireUnmatched `json:"unmatched,omitempty"` // replay output only, always present there
}

// recordedEffect is an effect as loaded from a replay file (request and response keep key order).
type recordedEffect struct {
	Seq       int             `json:"seq"`
	Kind      string          `json:"kind"`
	Target    string          `json:"target"`
	Key       string          `json:"key"`
	Request   json.RawMessage `json:"request"`
	Response  json.RawMessage `json:"response"`
	Error     string          `json:"error"`
	ErrorName string          `json:"error_name"`
	Dropped   string          `json:"dropped"`
}

// failure is the error a recorded call ends with, or "": its own, or that its response could not be recorded (it was
// too large, say). The app must not take an empty answer for the real one.
func (e *recordedEffect) failure() string {
	if e.Error != "" {
		return e.Error
	}
	if len(e.Response) > 0 && string(e.Response) != "null" {
		return ""
	}
	for _, d := range strings.Split(e.Dropped, "; ") {
		if why, ok := strings.CutPrefix(d, "response:"); ok {
			return "fidiba: the recording does not have the response of this call: " + why
		}
	}
	return ""
}

type recordedExchange struct {
	ExchangeID string           `json:"exchange_id"`
	SessionID  string           `json:"session_id"`
	StartedAt  string           `json:"started_at"`
	Effects    []recordedEffect `json:"effects"`

	PolicyVersion string `json:"redaction_policy_version"`
}

// UnmatchedCallError is returned in replay mode for a dependency call with no recorded answer. It is reported as a
// new dependency call in the replay output.
type UnmatchedCallError struct{ Kind, Key string }

func (e *UnmatchedCallError) Error() string {
	return fmt.Sprintf("fidiba replay: no recorded %s call matches %q (reported as a new dependency call)", e.Kind, e.Key)
}

type replayCursor struct {
	exchangeID string
	sessionID  string
	found      bool
	byKind     map[string][]*cursorEntry
	pos        map[string]int
	fallbackN  int
	unmatched  []wireUnmatched
	// clockFallback is the time once the recording runs out: its last clock read, else its start (algorithms.md 2.4).
	clockFallback time.Time
}

type cursorEntry struct {
	e    recordedEffect
	key  string
	used bool
}

// m is the match-key masker of the SDK's redactor (algorithms.md 2.5).
func newReplayCursor(ex *recordedExchange, id string, m *Redactor) *replayCursor {
	c := &replayCursor{exchangeID: id, byKind: map[string][]*cursorEntry{}, pos: map[string]int{}}
	if ex == nil {
		if id != "" {
			c.unmatched = append(c.unmatched, wireUnmatched{0, "exchange", id, "replay_exchange_not_found"})
		}
		return c
	}
	c.found, c.sessionID = true, ex.SessionID
	for _, e := range ex.Effects {
		c.byKind[e.Kind] = append(c.byKind[e.Kind], &cursorEntry{e: e, key: wireKey(e, m)})
	}
	for _, l := range c.byKind {
		for i := 1; i < len(l); i++ { // insertion sort by seq (files are already in order)
			for j := i; j > 0 && l[j-1].e.Seq > l[j].e.Seq; j-- {
				l[j-1], l[j] = l[j], l[j-1]
			}
		}
	}
	if t, err := time.Parse(time.RFC3339Nano, ex.StartedAt); err == nil {
		c.clockFallback = t
	}
	if l := c.byKind["clock"]; len(l) > 0 {
		var ms float64
		if json.Unmarshal(l[len(l)-1].e.Response, &ms) == nil {
			c.clockFallback = time.UnixMicro(int64(ms * 1000))
		}
	}
	return c
}

// take matches a dependency call by kind, order and key (algorithms.md 2).
func (c *replayCursor) take(kind, key string) *recordedEffect {
	l := c.byKind[kind]
	p := c.pos[kind]
	for p < len(l) && l[p].used {
		p++
	}
	c.pos[kind] = p
	for i := p; i < len(l); i++ {
		if !l[i].used && l[i].key == key {
			l[i].used = true
			return &l[i].e
		}
	}
	return nil
}

// next returns clock, random and id values strictly in order; nil when exhausted.
func (c *replayCursor) next(kind string) *recordedEffect {
	l := c.byKind[kind]
	p := c.pos[kind]
	if p >= len(l) {
		return nil
	}
	c.pos[kind] = p + 1
	l[p].used = true
	return &l[p].e
}

// fallbackBytes is the deterministic stream seeded by the exchange id (algorithms.md 2.4).
func (c *replayCursor) fallbackBytes(n int) []byte {
	var out []byte
	for len(out) < n {
		h := sha256.Sum256([]byte(c.exchangeID + "|" + strconv.Itoa(c.fallbackN)))
		c.fallbackN++
		out = append(out, h[:]...)
	}
	return out[:n]
}

// rawEffect is an effect as observed, redacted only if the exchange is sent.
type rawEffect struct {
	seq        int
	kind       string
	target     string
	shapeKey   string
	key        string // replay: the key the call was matched with
	request    any    // raw payload for the kind codec
	response   any    // raw payload, or func() any for lazy capture
	responseIn bool   // replay: response is a recorded wire payload (json.RawMessage)
	err        string
	errName    string // timeoutName, or ""
	durationMS float64
	hasDur     bool
	custom     bool // recorded through CallDependency: payloads redacted as JSON whatever the kind
}

const maxEffects = 2000

type failure struct {
	kind, message string
	frames        []string
}

// exchange is one request. The app's own reads and calls take mu, also while the exchange is processed, so mu is only
// ever held for a few assignments or to copy a row: never while anything is redacted, hashed, parsed or written.
type exchange struct {
	mu sync.Mutex
	captured
	seq        int
	truncated  bool
	finished   bool
	ndCount    int
	wantBodies bool   // the configured choice
	bodies     bool   // bodies are still kept: wantBodies, until the in-flight budget is spent
	budgeted   int    // bytes reserved from the in-flight budget, given back by release
	queuedWith int64  // budgeted when it joined the queue (sdkState.waitingBytes)
	released   bool   // processed: nothing may be reserved or kept after that
	waiting    bool   // for the first settings: nor after that
	early      bool   // it began before the first settings, which hold for it too
	path       string // what the rates were looked up with; empty for a job, which they are not for
	// clientGone says whether the client has left (nil: that cannot be told). It holds the request, so finish drops it.
	clientGone func() bool
	decision   *decision // set while it waits for the tenant key (procMu)
}

// reserved is what x has kept of the in-flight budget.
func (x *exchange) reserved() int {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.budgeted
}

// unweighed is about how many bytes a finished x holds that were not charged as they came: keys and messages. Bodies, rows
// and what calls were made with were, and its address and headers when it ended.
func (x *exchange) unweighed() int {
	x.mu.Lock()
	defer x.mu.Unlock()
	n := 0
	for _, e := range x.effects {
		n += 48 + len(e.target) + len(e.key) + len(e.err)
	}
	if x.failure != nil {
		n += len(x.failure.message)
	}
	return n
}

func sizeOfHeader(h map[string][]string) (n int) {
	for k, vs := range h {
		n += 48 + len(k)
		for _, v := range vs {
			n += 16 + len(v)
		}
	}
	return n
}

// captured is what an exchange is processed from.
type captured struct {
	id        string
	traceID   string
	startedAt time.Time
	endedAt   time.Time
	method    string
	url       string
	route     string
	reqHeader map[string][]string
	reqBody   []byte
	reqBytes  int
	reqLeft   int64 // of the request's content-length; negative when it is not known
	reqEnded  bool  // the app read the request body to its end
	resHeader map[string][]string
	// sniffedType is the Content-Type net/http added to the response. The body is redacted as one without a type (8.3).
	sniffedType string
	resBody     []byte
	resBytes    int
	resCut      bool // the response was cut off
	clientLeft  bool // after the answer had started: not a failure (algorithms.md 7)
	status      int
	effects     []*rawEffect
	failure     *failure
	replay      *replayCursor
	keyRed      *Redactor // replay: the redactor for its calls' keys, made at the first one
}

// snapshot is x as it is now, to process without x.mu. Bytes are only ever appended to a body, so sharing them is safe;
// an effect can still change, so it is copied under x.mu when it is read.
func (x *exchange) snapshot() *captured {
	x.mu.Lock()
	defer x.mu.Unlock()
	c := x.captured
	c.effects = append([]*rawEffect(nil), c.effects...)
	return &c
}

// requestCut reports whether the recorded request body is only the start of what was sent, as far as can be told: a
// JSON decoder stops at the end of its value, before the end of the stream. It can parse the whole body, so it is not
// for the request path.
func (c *captured) requestCut() bool {
	if c.reqBytes > len(c.reqBody) {
		return true
	}
	return c.reqBytes > 0 && !c.reqEnded && c.reqLeft != 0 && !wholeJSON(first(c.reqHeader, "content-type"), c.reqBody)
}

// markCut says that part of a body is missing. x.mu is held.
func (x *exchange) markCut(total, limit int) {
	if total > limit {
		x.truncated = true
	}
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (x *exchange) addEffect(e *rawEffect) *rawEffect {
	x.mu.Lock()
	defer x.mu.Unlock()
	e.seq = x.seq
	x.seq++
	if len(x.effects) < maxEffects {
		x.effects = append(x.effects, e)
	} else {
		x.truncated = true
	}
	return e
}

func (x *exchange) setFailure(f failure, override bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.failure == nil || override {
		x.failure = &f
	}
}

// endedWith is setFailure for how the answer ended, to which an error that the app only logged gives way.
func (x *exchange) endedWith(kind, message string) {
	x.setFailure(failure{kind, message, nil}, x.logged() != nil)
}

// left says whether the client has gone.
func (x *exchange) left() bool {
	x.mu.Lock()
	gone := x.clientGone
	x.mu.Unlock()
	return gone != nil && gone()
}

// logged is the error the app only logged, if that is the request's failure.
func (x *exchange) logged() *failure {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.failure != nil && x.failure.kind == "swallowed" {
		return x.failure
	}
	return nil
}

func (x *exchange) noteUnmatched(kind, key string, seq int) {
	if x.replay == nil {
		return
	}
	for _, u := range x.replay.unmatched {
		if u.Reason == "replay_exchange_not_found" {
			return
		}
	}
	x.replay.unmatched = append(x.replay.unmatched, wireUnmatched{seq, kind, key, "new_dependency_call"})
}

type ctxKey struct{}

func withExchange(ctx context.Context, x *exchange) context.Context {
	return context.WithValue(ctx, ctxKey{}, x)
}

func fromContext(ctx context.Context) *exchange {
	if ctx == nil {
		return nil
	}
	x, _ := ctx.Value(ctxKey{}).(*exchange)
	return x
}

// CurrentExchangeID returns the exchange id of the request in ctx, or "".
func CurrentExchangeID(ctx context.Context) string {
	if x := fromContext(ctx); x != nil {
		return x.id
	}
	return ""
}

// SetRoute sets the route template of the current request (when the router is not net/http.ServeMux).
func SetRoute(ctx context.Context, route string) {
	if x := fromContext(ctx); x != nil {
		x.mu.Lock()
		x.route = CanonicalRoute(route)
		x.mu.Unlock()
	}
}

const maxSafeInt = 1<<53 - 1

var numberLiteral = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$`)

// encodeValue turns Go values into the JSON value shapes of algorithms.md section 1 (tags for bytes, times,
// big integers and decimals).
func encodeValue(v any) any { return encodeDepth(v, 0, false) }

// encodeSQLValue is encodeValue for SQL parameters and rows: drivers such as go-sql-driver/mysql return text
// columns as []byte, so valid UTF-8 bytes are text (and get the field rules and detectors), not $b64.
func encodeSQLValue(v any) any { return encodeDepth(v, 0, true) }

func encodeDepth(v any, depth int, textBytes bool) any {
	if depth > 32 {
		return "[depth]"
	}
	switch x := v.(type) {
	case nil:
		return nil
	case string, bool, *Object:
		return x
	case json.Number:
		if !numberLiteral.MatchString(string(x)) { // an app can put any text in one
			return string(x)
		}
		return x
	case []byte:
		if textBytes && utf8.Valid(x) {
			return string(x)
		}
		return tag("$b64", base64.StdEncoding.EncodeToString(x))
	case time.Time:
		return tag("$date", x.UTC().Format("2006-01-02T15:04:05.000Z"))
	case int:
		return encodeInt(int64(x))
	case int8, int16, int32, int64:
		return encodeInt(reflect.ValueOf(x).Int())
	case uint, uint8, uint16, uint32, uint64:
		u := reflect.ValueOf(x).Uint()
		if u <= maxSafeInt {
			return json.Number(strconv.FormatUint(u, 10))
		}
		return tag("$bigint", strconv.FormatUint(u, 10))
	case float32:
		return encodeFloat(float64(x))
	case float64:
		return encodeFloat(x)
	case *big.Int:
		return tag("$bigint", x.String())
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = encodeDepth(e, depth+1, textBytes)
		}
		return out
	case map[string]any:
		o := &Object{Vals: map[string]any{}}
		for _, k := range sortedKeys(x) {
			o.Set(k, encodeDepth(x[k], depth+1, textBytes))
		}
		return o
	case json.Marshaler:
		return viaJSON(x)
	case encoding.TextMarshaler:
		if p := reflect.ValueOf(v); p.Kind() == reflect.Pointer && p.IsNil() {
			return nil // its method can be one of the value
		}
		// net.IP, netip.Addr, uuid.UUID, ...: their text form reaches the detectors (an IP as octets would not).
		if b, err := x.MarshalText(); err == nil {
			return string(b)
		}
		return nil
	case error:
		return x.Error()
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Slice, reflect.Array:
		if s, ok := v.(fmt.Stringer); ok && rv.Type().Name() != "" {
			return s.String() // a named byte or value list with its own text form
		}
		out := make([]any, rv.Len())
		for i := range out {
			out[i] = encodeDepth(rv.Index(i).Interface(), depth+1, textBytes)
		}
		return out
	case reflect.Pointer:
		if rv.IsNil() {
			return nil
		}
		return encodeDepth(rv.Elem().Interface(), depth+1, textBytes)
	case reflect.Struct, reflect.Map:
		// Field names must reach the redactor's name rules, so structs and typed maps keep their structure
		// (as encoding/json writes them) instead of becoming one fmt.Sprint string.
		return viaJSON(v)
	}
	if s, ok := v.(fmt.Stringer); ok {
		return s.String()
	}
	return fmt.Sprint(v)
}

// viaJSON encodes v with encoding/json and parses it back into JSON value shapes. A value that cannot be
// marshalled is dropped (fail-closed) rather than written as fmt.Sprint text.
func viaJSON(v any) any {
	data, err := json.Marshal(v)
	if err != nil {
		return "[unencodable]"
	}
	out, err := parseJSON(data)
	if err != nil {
		return "[unencodable]"
	}
	return out
}

func tag(k string, v any) *Object {
	o := &Object{}
	o.Set(k, v)
	return o
}

func encodeInt(i int64) any {
	if i <= maxSafeInt && i >= -maxSafeInt {
		return json.Number(strconv.FormatInt(i, 10))
	}
	return tag("$bigint", strconv.FormatInt(i, 10))
}

func encodeFloat(f float64) any {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return jsNumber(f)
	}
	return json.Number(jsNumber(f))
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j-1] > keys[j]; j-- {
			keys[j-1], keys[j] = keys[j], keys[j-1]
		}
	}
	return keys
}

// decodeValue turns a recorded JSON value back into Go values for database/sql: tags become []byte, time.Time,
// strings (big integers and decimals keep their text); numbers become int64 or float64.
func decodeValue(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		f, _ := x.Float64()
		return f
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = decodeValue(e)
		}
		return out
	case *Object:
		if len(x.Keys) == 1 {
			k := x.Keys[0]
			s, isStr := x.Vals[k].(string)
			switch {
			case k == "$b64" && isStr:
				b, err := base64.StdEncoding.DecodeString(s)
				if err == nil {
					return b
				}
			case k == "$date" && isStr:
				if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
					return t
				}
				return s
			case (k == "$bigint" || k == "$dec") && isStr:
				return s
			}
		}
		return x
	}
	return v
}

// replayRedactor is the replay redactor r for the calls of one request: a test credential the request signs in with
// (replay.headers in fidiba.yaml) stands in the app's keys too, where the recording has the marker of the secret it
// replaced (8.9).
func (x *exchange) replayRedactor(r *Redactor) *Redactor {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.keyRed == nil {
		x.keyRed = r.carrying(func(r *Redactor) {
			r.RedactURL(x.url)
			r.RedactHeaders(x.reqHeader)
		})
	}
	return x.keyRed
}
