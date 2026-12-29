package fidibapgx

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	fidiba "github.com/fidiba-dev/fidiba-go"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// maxRows is how many rows of a result, or of a COPY, are recorded.
const maxRows = 1000

// typeMaps hold the types every Postgres has. A map caches, so it is one goroutine's at a time.
var typeMaps = sync.Pool{New: func() any { return pgtype.NewMap() }}

// params are a statement's arguments as recorded. They are read here, not when the exchange is processed: the app may
// change what they point to by then.
func params(args []any) []any {
	out := make([]any, 0, len(args))
	for _, a := range args {
		if !isOption(a) {
			out = append(out, param(a))
		}
	}
	return out
}

// param is an argument as recorded, or what stands for one that is too long.
func param(a any) any {
	n := 0
	switch x := a.(type) {
	case []byte:
		n = len(x) // before it is copied
	case json.RawMessage:
		n = len(x)
	}
	if n <= fidiba.MaxArgument {
		a = plain(a)
		switch x := a.(type) {
		case string:
			n = len(x)
		case []byte:
			n = len(x)
		case json.RawMessage:
			n = len(x)
		}
	}
	if n > fidiba.MaxArgument {
		return fidiba.TooLong
	}
	return a
}

func plain(a any) (out any) {
	defer func() {
		if recover() != nil {
			out = nil // a method of the argument's own, called on a nil pointer
		}
	}()
	switch x := a.(type) {
	case nil, bool, string, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, time.Time:
		return a
	case *time.Time:
		if x == nil {
			return nil
		}
		return *x
	case []byte:
		return slices.Clone(x)
	case json.RawMessage:
		return slices.Clone(x)
	case [16]byte:
		return fmt.Sprintf("%x-%x-%x-%x-%x", x[:4], x[4:6], x[6:8], x[8:10], x[10:])
	case driver.Valuer:
		v, err := x.Value()
		if err != nil {
			return nil
		}
		return plain(v)
	case encoding.TextMarshaler:
		b, err := x.MarshalText()
		if err != nil {
			return nil
		}
		return string(b)
	}
	if v := reflect.ValueOf(a); v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil
		}
		return plain(v.Elem().Interface())
	}
	b, err := json.Marshal(a)
	if err != nil {
		return fmt.Sprintf("%T", a)
	}
	return json.RawMessage(b)
}

func endExec(call *fidiba.Call, tag pgconn.CommandTag, err error) {
	if err != nil {
		call.End(nil, err)
		return
	}
	n := tag.RowsAffected()
	call.End(fidiba.SQLResponse{Columns: []string{}, Rows: [][]any{}, RowCount: &n, Command: commandOf(tag)}, nil)
}

// commandOf is a tag without its counts: "INSERT 0 1" is an INSERT.
func commandOf(tag pgconn.CommandTag) string { return strings.TrimRight(tag.String(), " 0123456789") }

// recordedRows are live rows, copied as the app reads them.
type recordedRows struct {
	pgx.Rows
	call *fidiba.Call
	mu   sync.Mutex // the exchange can be processed while the app still reads
	fds  []pgconn.FieldDescription
	seen bool // fds is set: a statement without columns has none
	raw  [][][]byte
	read int64
	tag  *pgconn.CommandTag
	own  bool // the app failed to read a row, and the query did not
	more bool // rows that were read are not in raw
	over bool // there was no room for them: nothing is kept
}

func record(call *fidiba.Call, rows pgx.Rows, err error) pgx.Rows {
	if call == nil {
		return rows
	}
	if err != nil {
		call.End(nil, err)
		return rows
	}
	r := &recordedRows{Rows: rows, call: call}
	call.End(r.response, nil)
	return r
}

func (r *recordedRows) Next() bool {
	r.mu.Lock()
	r.describe() // before Next, which gives the connection back to its pool after the last row
	r.mu.Unlock()
	ok := r.Rows.Next()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !ok {
		r.finish()
		return false
	}
	r.read++
	if r.over || len(r.raw) >= maxRows {
		r.more = true
		return true
	}
	values := r.Rows.RawValues()
	size := 48 * len(values)
	for _, v := range values {
		size += len(v)
	}
	if !r.call.Keep(size) {
		r.over, r.raw = true, nil
		return true
	}
	row := make([][]byte, len(values))
	for i, v := range values {
		row[i] = slices.Clone(v) // pgx reads the next row into the same buffer; a NULL stays nil
	}
	r.raw = append(r.raw, row)
	return true
}

func (r *recordedRows) Close() {
	r.mu.Lock()
	r.describe()
	r.mu.Unlock()
	r.Rows.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.finish()
}

func (r *recordedRows) Scan(dest ...any) error {
	err := r.Rows.Scan(dest...)
	r.failed(err)
	return err
}

func (r *recordedRows) Values() ([]any, error) {
	values, err := r.Rows.Values()
	r.failed(err)
	return values, err
}

// failed notes that the app could not read a row, which pgx makes the error of the rows. The query had none.
func (r *recordedRows) failed(err error) {
	if err != nil {
		r.mu.Lock()
		r.own = true
		r.mu.Unlock()
	}
}

// describe copies the column descriptions while they are these rows': the connection uses their memory again.
func (r *recordedRows) describe() {
	if !r.seen && r.tag == nil {
		r.fds, r.seen = slices.Clone(r.Rows.FieldDescriptions()), true
	}
}

// finish notes how the query ended, once.
func (r *recordedRows) finish() {
	if r.tag != nil {
		return
	}
	tag := r.Rows.CommandTag()
	r.tag = &tag
	if err := r.Rows.Err(); err != nil && !r.own {
		r.call.End(nil, err)
	}
}

func (r *recordedRows) response() any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.over || r.tag == nil && !r.seen {
		return fidiba.NotKept
	}
	m := typeMaps.Get().(*pgtype.Map)
	defer typeMaps.Put(m)
	out := fidiba.SQLResponse{Columns: []string{}, Rows: make([][]any, len(r.raw)), Truncated: r.more}
	for _, fd := range r.fds {
		out.Columns = append(out.Columns, fd.Name)
		out.Types = append(out.Types, typeName(m, fd.DataTypeOID))
	}
	for i, raw := range r.raw {
		row := make([]any, len(raw))
		for j, b := range raw {
			row[j] = decode(m, r.fds[j], b)
		}
		out.Rows[i] = row
	}
	if r.tag == nil {
		return out // the app is still reading: how many rows there are is not known
	}
	n := r.read
	if r.tag.String() != "" {
		n, out.Command = r.tag.RowsAffected(), commandOf(*r.tag)
	}
	out.RowCount = &n
	return out
}

// typeName is a column type as recorded: its name when every Postgres has it, else its number.
func typeName(m *pgtype.Map, oid uint32) string {
	if t, ok := m.TypeForOID(oid); ok {
		return t.Name
	}
	return strconv.FormatUint(uint64(oid), 10)
}

func typeOID(m *pgtype.Map, name string) uint32 {
	if t, ok := m.TypeForName(name); ok {
		return t.OID
	}
	n, _ := strconv.ParseUint(name, 10, 32)
	return uint32(n)
}

// decode is a value as recorded: JSON for JSON, numbers, booleans, times and bytes as they are, and the text Postgres
// writes for everything else.
func decode(m *pgtype.Map, fd pgconn.FieldDescription, b []byte) any {
	if b == nil {
		return nil
	}
	raw := func() any {
		if fd.Format == pgx.TextFormatCode {
			return string(b)
		}
		return b
	}
	if fd.DataTypeOID == pgtype.JSONOID || fd.DataTypeOID == pgtype.JSONBOID {
		if fd.DataTypeOID == pgtype.JSONBOID && fd.Format == pgx.BinaryFormatCode && len(b) > 0 {
			b = b[1:] // its version
		}
		if json.Valid(b) {
			return json.RawMessage(b)
		}
		return raw()
	}
	t, ok := m.TypeForOID(fd.DataTypeOID)
	if !ok || fd.DataTypeOID == pgtype.QCharOID { // whose one byte pgx reads as a number
		return raw()
	}
	v, err := t.Codec.DecodeValue(m, fd.DataTypeOID, fd.Format, b)
	if err != nil {
		return raw()
	}
	switch x := v.(type) {
	case float32:
		return finite(float64(x), v)
	case float64:
		return finite(x, v)
	case bool, int16, int32, int64, string, []byte, time.Time:
		return v
	}
	if fd.Format == pgx.TextFormatCode {
		return string(b)
	}
	text, err := m.Encode(fd.DataTypeOID, pgx.TextFormatCode, writable(v), nil)
	if err != nil {
		return b
	}
	if fd.DataTypeOID == pgtype.InetOID {
		return hostAddress(string(text)) // as Postgres writes it, and as the address detectors read it
	}
	return string(text)
}

// finite is v, or the text of a number that JSON has none for.
func finite(f float64, v any) any {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	return v
}

// writable is v as pgx can write it: it reads ranges of any, but cannot write them.
func writable(v any) any {
	switch x := v.(type) {
	case pgtype.Range[any]:
		return valueRange{x}
	case pgtype.Multirange[pgtype.Range[any]]:
		out := make(pgtype.Multirange[valueRange], len(x))
		for i, r := range x {
			out[i] = valueRange{r}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = writable(e)
		}
		return out
	}
	return v
}

// valueRange is a range whose bounds are their values, not pointers to them.
type valueRange struct{ pgtype.Range[any] }

func (r valueRange) Bounds() (lower, upper any) { return r.Lower, r.Upper }

// hostAddress is an address without the /32 or /128 that says it is one host.
func hostAddress(s string) string {
	if p, err := netip.ParsePrefix(s); err == nil && p.IsSingleIP() {
		return p.Addr().String()
	}
	return s
}

// secretJSON is a JSON column that was redacted whole.
var secretJSON = regexp.MustCompile(`^"\[(?:secret|redacted):[^"\]]*\]"$`)

// readable is text, or a stand-in of the same type when it cannot be read as one: a pseudonym keeps the look of an
// address or a UUID, not always its rules, and a marker stands for a number too. The same text always gets the same
// stand-in.
func readable(m *pgtype.Map, oid uint32, text []byte) []byte {
	t, ok := m.TypeForOID(oid)
	if text == nil || !ok {
		return text
	}
	if _, err := t.Codec.DecodeValue(m, oid, pgx.TextFormatCode, text); err == nil {
		if (oid == pgtype.JSONOID || oid == pgtype.JSONBOID) && secretJSON.Match(text) {
			return []byte("{}")
		}
		return text
	}
	if c, ok := t.Codec.(*pgtype.ArrayCodec); ok {
		e := string(readable(m, c.ElementType.OID, text))
		return []byte(`{"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(e) + `"}`)
	}
	h := sha256.Sum256(text)
	switch oid {
	case pgtype.InetOID:
		return fmt.Appendf(nil, "10.%d.%d.%d", h[0], h[1], h[2])
	case pgtype.CIDROID:
		return fmt.Appendf(nil, "10.%d.%d.0/24", h[0], h[1])
	case pgtype.UUIDOID:
		return fmt.Appendf(nil, "%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
	case pgtype.MacaddrOID:
		return []byte(net.HardwareAddr(h[:6]).String())
	case pgtype.Int2OID, pgtype.Int4OID, pgtype.Int8OID, pgtype.OIDOID, pgtype.Float4OID, pgtype.Float8OID, pgtype.NumericOID:
		return []byte("0")
	case pgtype.BoolOID:
		return []byte("f")
	case pgtype.DateOID:
		return []byte("2000-01-01")
	case pgtype.TimestampOID:
		return []byte("2000-01-01 00:00:00")
	case pgtype.TimestamptzOID:
		return []byte("2000-01-01 00:00:00+00")
	case pgtype.TimeOID, pgtype.IntervalOID:
		return []byte("00:00:00")
	}
	return text
}

// encode is the reverse: the value as Postgres writes it in text.
func encode(m *pgtype.Map, oid uint32, v any) []byte {
	isJSON := oid == pgtype.JSONOID || oid == pgtype.JSONBOID
	switch x := v.(type) {
	case nil:
		return nil
	case json.RawMessage:
		return x
	case string:
		if !isJSON && oid != pgtype.ByteaOID {
			return []byte(x)
		}
		if oid == pgtype.ByteaOID {
			v = []byte(x)
		}
	case []byte:
		if !isJSON && oid != pgtype.ByteaOID {
			return x
		}
	}
	if isJSON {
		b, _ := json.Marshal(v)
		return b
	}
	if b, err := m.Encode(oid, pgx.TextFormatCode, v, nil); err == nil && b != nil {
		return b
	}
	return []byte(fmt.Sprint(v))
}

// replayedRows are the rows of a recording.
type replayedRows struct {
	m       *pgtype.Map
	fds     []pgconn.FieldDescription
	rows    [][][]byte
	current [][]byte
	tag     pgconn.CommandTag
	err     error
	late    error // how the query failed after these rows
	short   bool  // the recorded app closed the rows early, or was reading them when its request ended
	closed  bool
}

func replayed(call *fidiba.Call) *replayedRows {
	rec, err := call.RecordedSQL()
	if rec == nil {
		return &replayedRows{err: pgError(err), closed: true}
	}
	r := &replayedRows{m: pgtype.NewMap()}
	r.m.RegisterType(&pgtype.Type{Name: "timestamptz", OID: pgtype.TimestamptzOID, Codec: &pgtype.TimestamptzCodec{ScanLocation: time.Local}}) // as pgx reads one live
	if err != nil {
		r.late = pgError(err)
	}
	for i, name := range rec.Columns {
		r.fds = append(r.fds, pgconn.FieldDescription{Name: name, DataTypeOID: typeOID(r.m, rec.Types[i]), Format: pgx.TextFormatCode})
	}
	for _, row := range rec.Rows {
		raw := make([][]byte, len(r.fds))
		for i := range min(len(row), len(raw)) {
			oid := r.fds[i].DataTypeOID
			raw[i] = readable(r.m, oid, encode(r.m, oid, row[i]))
		}
		r.rows = append(r.rows, raw)
	}
	n := int64(len(rec.Rows))
	if rec.RowCount != nil {
		n = *rec.RowCount
	}
	r.short = len(rec.Columns) > 0 && (rec.RowCount == nil || int64(len(rec.Rows)) < n && !rec.Truncated)
	switch rec.Command {
	case "SELECT", "UPDATE", "DELETE", "MERGE", "COPY", "FETCH", "MOVE":
		r.tag = pgconn.NewCommandTag(fmt.Sprintf("%s %d", rec.Command, n))
	case "INSERT":
		r.tag = pgconn.NewCommandTag(fmt.Sprintf("INSERT 0 %d", n))
	default:
		r.tag = pgconn.NewCommandTag(rec.Command)
	}
	return r
}

// errShort keeps an app that reads further than the recorded one did from taking the first rows for all of them.
var errShort = errors.New("fidiba: the recording has only the rows that were read when it was made")

var (
	pgErrorRe    = regexp.MustCompile(`(?s)^(.*?\s)?([A-Z]{3,}): (.*) \(SQLSTATE ([0-9A-Z]{5})\)$`)
	constraintRe = regexp.MustCompile(`constraint "([^"]+)"`)
)

// sentinels are the errors apps compare with, by the text a recording has of them.
var sentinels = []error{context.DeadlineExceeded, context.Canceled, pgx.ErrTxClosed}

// recordedError is an error of the recorded text that wraps one apps know.
type recordedError struct {
	text string
	is   error
}

func (e *recordedError) Error() string { return e.text }
func (e *recordedError) Unwrap() error { return e.is }

// pgError is a recorded error as pgx returns it: apps decide by its code. What the text does not say is left out.
func pgError(err error) error {
	var unmatched *fidiba.UnmatchedCallError
	if errors.As(err, &unmatched) {
		return err
	}
	for _, known := range sentinels {
		if err.Error() == known.Error() {
			return known
		}
		if strings.HasSuffix(err.Error(), known.Error()) {
			return &recordedError{err.Error(), known}
		}
	}
	m := pgErrorRe.FindStringSubmatch(err.Error())
	if m == nil {
		return err
	}
	e := &pgconn.PgError{Severity: m[2], SeverityUnlocalized: m[2], Message: m[3], Code: m[4]}
	if c := constraintRe.FindStringSubmatch(m[3]); c != nil {
		e.ConstraintName = c[1]
	}
	if m[1] != "" { // "statement description failed: ERROR: ..."
		return &recordedError{err.Error(), e}
	}
	return e
}

func (r *replayedRows) Err() error                                   { return r.err }
func (r *replayedRows) CommandTag() pgconn.CommandTag                { return r.tag }
func (r *replayedRows) FieldDescriptions() []pgconn.FieldDescription { return r.fds }
func (r *replayedRows) RawValues() [][]byte                          { return r.current }
func (r *replayedRows) Conn() *pgx.Conn                              { return nil }

// Close ends the rows as the query ended, unless the app's own error came first.
func (r *replayedRows) Close() {
	if !r.closed && r.err == nil {
		r.err = r.late
	}
	r.closed = true
}

func (r *replayedRows) Next() bool {
	if r.closed || len(r.rows) == 0 {
		if !r.closed && r.short {
			r.err = errShort
		}
		r.Close()
		return false
	}
	r.current, r.rows = r.rows[0], r.rows[1:]
	return true
}

func (r *replayedRows) Scan(dest ...any) error {
	err := r.scan(dest)
	if err != nil {
		r.err, r.closed = err, true
	}
	return err
}

func (r *replayedRows) scan(dest []any) error {
	if len(dest) == 1 {
		if s, ok := dest[0].(pgx.RowScanner); ok {
			return s.ScanRow(r)
		}
	}
	return pgx.ScanRow(r.m, r.fds, r.current, dest...)
}

func (r *replayedRows) Values() ([]any, error) {
	if r.closed {
		return nil, errors.New("rows is closed")
	}
	out := make([]any, len(r.current))
	for i, b := range r.current {
		if b == nil {
			continue
		}
		t, ok := r.m.TypeForOID(r.fds[i].DataTypeOID)
		if !ok {
			out[i] = string(b)
			continue
		}
		v, err := t.Codec.DecodeValue(r.m, r.fds[i].DataTypeOID, pgx.TextFormatCode, b)
		if err != nil {
			r.err, r.closed = err, true
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

// row is a QueryRow result: the first of rows.
type row struct{ pgx.Rows }

func (r row) Scan(dest ...any) error {
	defer r.Close()
	if err := r.Err(); err != nil {
		return err
	}
	for _, d := range dest {
		if _, ok := d.(*pgtype.DriverBytes); ok {
			return errors.New("cannot scan into *pgtype.DriverBytes from QueryRow")
		}
	}
	if !r.Next() {
		if err := r.Err(); err != nil {
			return err
		}
		return pgx.ErrNoRows
	}
	if err := r.Rows.Scan(dest...); err != nil {
		return err
	}
	r.Close()
	return r.Err()
}

// copySource hands COPY's rows on, keeping the first of them.
type copySource struct {
	pgx.CopyFromSource
	call    *fidiba.Call
	sql     string
	columns []string
	mu      sync.Mutex
	rows    [][]any
}

func (c *copySource) Values() ([]any, error) {
	values, err := c.CopyFromSource.Values()
	if err != nil {
		return values, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.rows) < maxRows {
		row := make([]any, len(values))
		size := 0
		for i, v := range values {
			row[i] = param(v)
			switch x := row[i].(type) {
			case string:
				size += len(x)
			case []byte:
				size += len(x)
			case json.RawMessage:
				size += len(x)
			}
		}
		if c.call.Keep(size + 48*len(row)) {
			c.rows = append(c.rows, row)
		}
	}
	return values, nil
}

func (c *copySource) request() any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return fidiba.SQLRequest{SQL: c.sql, Columns: c.columns, Rows: append([][]any{}, c.rows...)}
}
