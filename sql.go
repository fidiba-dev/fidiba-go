package fidiba

// database/sql: wrap the driver (or connector) the app opens:
//
//	sql.Register("fidiba-postgres", fidiba.WrapDriver(&pq.Driver{}))
//	db, _ := sql.Open("fidiba-postgres", dsn)
//	// or: db := sql.OpenDB(fidiba.WrapConnector(connector))
//
// Queries must use the *Context methods (QueryContext, ExecContext, ...) with the request's context to be captured.
// In replay mode the wrapped driver never dials: calls inside a replayed request are answered from the recording, and
// other calls (startup migrations, background jobs) get an empty answer.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"time"
)

const maxRecordedRows = 1000

// WrapDriver returns a driver that records and replays the queries of d.
func WrapDriver(d driver.Driver) driver.Driver { return &wDriver{d: d} }

// WrapConnector returns a connector that records and replays the queries of c (for sql.OpenDB).
func WrapConnector(c driver.Connector) driver.Connector { return &wConnector{c: c} }

type wDriver struct{ d driver.Driver }

func (w *wDriver) Open(dsn string) (driver.Conn, error) {
	dial := func(context.Context) (driver.Conn, error) { return w.d.Open(dsn) }
	return newConn(context.Background(), dial, targetOf(dsn), w.d)
}

func (w *wDriver) OpenConnector(dsn string) (driver.Connector, error) {
	if dc, ok := w.d.(driver.DriverContext); ok {
		c, err := dc.OpenConnector(dsn)
		if err != nil {
			return nil, err
		}
		return &wConnector{c: c, d: w, target: targetOf(dsn)}, nil
	}
	return &dsnConnector{dsn: dsn, d: w}, nil
}

type dsnConnector struct {
	dsn string
	d   *wDriver
}

func (c *dsnConnector) Connect(context.Context) (driver.Conn, error) { return c.d.Open(c.dsn) }
func (c *dsnConnector) Driver() driver.Driver                        { return c.d }

type wConnector struct {
	c      driver.Connector
	d      driver.Driver
	target string
}

func (w *wConnector) Connect(ctx context.Context) (driver.Conn, error) {
	return newConn(ctx, w.c.Connect, w.target, w.c.Driver())
}

// Close closes the driver's connector, as sql.DB.Close does when it can be.
func (w *wConnector) Close() error {
	if c, ok := w.c.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func (w *wConnector) Driver() driver.Driver {
	if w.d != nil {
		return w.d
	}
	return &wDriver{d: w.c.Driver()}
}

// targetOf returns the database name of a DSN for the effect target (never credentials or other parameters).
func targetOf(dsn string) string {
	if i := strings.Index(dsn, "://"); i >= 0 { // URL: scheme://user:pass@host/db?params
		rest := dsn[i+3:]
		rest, _, _ = strings.Cut(rest, "?")
		rest, _, _ = strings.Cut(rest, "#")
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			rest = rest[at+1:]
		}
		if slash := strings.Index(rest, "/"); slash >= 0 {
			return rest[slash+1:]
		}
		return ""
	}
	if at := strings.LastIndex(dsn, "@"); at >= 0 || strings.Contains(dsn, "tcp(") || strings.HasPrefix(dsn, "/") {
		// mysql: user:pass@tcp(host)/db?params (the password may hold "/" or "@"; params may hold "/").
		rest := dsn
		if at >= 0 {
			rest = dsn[at+1:]
		}
		if p := strings.LastIndex(rest, ")"); p >= 0 {
			rest = rest[p+1:]
		}
		rest, _, _ = strings.Cut(rest, "?")
		if slash := strings.Index(rest, "/"); slash >= 0 {
			return rest[slash+1:]
		}
		return ""
	}
	// key=value (Postgres): only dbname; anything else may be a credential.
	for _, f := range strings.Fields(dsn) {
		if v, ok := strings.CutPrefix(f, "dbname="); ok {
			return strings.Trim(v, "'")
		}
	}
	return ""
}

type wConn struct {
	target  string
	dialect string
	inner   driver.Conn // nil for a connection opened in replay
}

func newConn(ctx context.Context, dial func(context.Context) (driver.Conn, error), target string, d driver.Driver) (driver.Conn, error) {
	c := &wConn{target: target, dialect: dialectOf(d)}
	if s := getState(); s != nil && s.cfg.mode == ModeReplay {
		return c, nil // nothing in replay reaches the database
	}
	inner, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	c.inner = inner
	return c, nil
}

// dialectOf is the kind of database a driver is for, by its package.
func dialectOf(d driver.Driver) string {
	name := fmt.Sprintf("%T", d)
	for _, dialect := range []string{"mysql", "sqlite"} {
		if strings.Contains(name, dialect) {
			return dialect
		}
	}
	return "postgres"
}

func (c *wConn) conn() (driver.Conn, error) {
	if c.inner == nil {
		return nil, errors.New("fidiba: a connection opened in replay mode has no database")
	}
	return c.inner, nil
}

// inReplay reports whether database calls are answered without a database (session.go): always, in replay mode.
func inReplay(ctx context.Context) bool {
	s, _ := active(ctx)
	return s != nil && s.cfg.mode == ModeReplay
}

func (c *wConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

func (c *wConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	st := &wStmt{c: c, query: query}
	if s := getState(); s != nil && s.cfg.mode == ModeReplay {
		return st, nil // an app that prepares its statements when it starts has no database here
	}
	if err := st.prepare(ctx); err != nil {
		return nil, err
	}
	return st, nil
}

// prepare makes the driver's own statement, if there is none yet.
func (s *wStmt) prepare(ctx context.Context) error {
	if s.inner != nil {
		return nil
	}
	conn, err := s.c.conn()
	if err != nil {
		return err
	}
	var inner driver.Stmt
	if pc, ok := conn.(driver.ConnPrepareContext); ok {
		inner, err = pc.PrepareContext(ctx, s.query)
	} else {
		inner, err = conn.Prepare(s.query)
	}
	if err == nil {
		s.inner = inner
	}
	return err
}

func (c *wConn) Close() error {
	if c.inner == nil {
		return nil
	}
	return c.inner.Close()
}

func (c *wConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *wConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if inReplay(ctx) {
		return noopTx{}, nil
	}
	inner, err := c.conn()
	if err != nil {
		return nil, err
	}
	if b, ok := inner.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	// What database/sql says of a driver that cannot.
	if opts.Isolation != driver.IsolationLevel(sql.LevelDefault) {
		return nil, errors.New("sql: driver does not support non-default isolation level")
	}
	if opts.ReadOnly {
		return nil, errors.New("sql: driver does not support read-only transactions")
	}
	return inner.Begin() //nolint:staticcheck // fallback for old drivers
}

type noopTx struct{}

func (noopTx) Commit() error   { return nil }
func (noopTx) Rollback() error { return nil }

func (c *wConn) Ping(ctx context.Context) error {
	if s := getState(); s != nil && s.cfg.mode == ModeReplay {
		return nil
	}
	inner, err := c.conn()
	if err != nil {
		return err
	}
	if p, ok := inner.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *wConn) ResetSession(ctx context.Context) error {
	if r, ok := c.inner.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *wConn) IsValid() bool {
	if v, ok := c.inner.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

// CheckNamedValue lets driver-specific argument types through to the real driver.
func (c *wConn) CheckNamedValue(nv *driver.NamedValue) error {
	inner := c.inner
	_, query := inner.(driver.QueryerContext)
	_, exec := inner.(driver.ExecerContext)
	if inner != nil && !query && !exec {
		return nil // the call is a statement's, which checks the app's own value again
	}
	return checkValue(inner, nv)
}

func checkValue(inner driver.Conn, nv *driver.NamedValue) error {
	if ch, ok := inner.(driver.NamedValueChecker); ok {
		return ch.CheckNamedValue(nv)
	}
	if inner == nil {
		return nil // replay without a connection: keep the value as the app gave it
	}
	return driver.ErrSkip
}

func (c *wConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	call := c.begin(ctx, query, args)
	if call.replaying() {
		return replayRows(call)
	}
	inner, err := c.conn()
	if err != nil {
		call.end(nil, err)
		return nil, err
	}
	q, ok := inner.(driver.QueryerContext)
	if !ok {
		discard(call)
		return nil, driver.ErrSkip // database/sql prepares instead; the statement records it
	}
	rows, err := q.QueryContext(ctx, query, args)
	rows, err = recordRows(call, rows, err)
	return c.readVersion(ctx, query, rows, err)
}

func (c *wConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	call := c.begin(ctx, query, args)
	if call.replaying() {
		return replayResult(call)
	}
	inner, err := c.conn()
	if err != nil {
		call.end(nil, err)
		return nil, err
	}
	e, ok := inner.(driver.ExecerContext)
	if !ok {
		discard(call)
		return nil, driver.ErrSkip
	}
	res, err := e.ExecContext(ctx, query, args)
	return recordResult(call, res, err)
}

func (c *wConn) begin(ctx context.Context, query string, args []driver.NamedValue) *call {
	if !Captured(ctx) {
		return nil
	}
	params := make([]any, len(args))
	for i, a := range args {
		params[i] = plainParam(a.Value)
	}
	req, _ := shortArgs(SQLRequest{SQL: query, Params: params, dialect: c.dialect}, MaxArgument)
	if inReplay(ctx) {
		key := SQLKey(query)
		return beginCall(ctx, "sql", c.target, key, req, key)
	}
	req = snapshot(req) // the app may reuse a buffer once the call returns
	call := beginCall(ctx, "sql", c.target, "", req, "")
	if call != nil {
		call.x.mu.Lock()
		if !call.s.reserve(call.x, sizeOf(req)) {
			call.eff.request, _ = shortArgs(req, 0)
		}
		call.x.mu.Unlock()
	}
	return call
}

// plainParam is the value an argument stands for: a sql.NullString is its text, a pointer what it points to. Recorded as
// the struct it is, its text would not be masked as its column's value.
func plainParam(a any) (out any) {
	defer func() {
		if recover() != nil {
			out = nil // a method of the argument's own, called on a nil pointer
		}
	}()
	for range 8 {
		if v, ok := a.(driver.Valuer); ok {
			var err error
			if a, err = v.Value(); err != nil {
				return nil // the call fails with it
			}
			continue
		}
		v := reflect.ValueOf(a)
		if v.Kind() != reflect.Pointer || a == nil {
			return a
		}
		if _, ok := a.(encoding.TextMarshaler); ok && v.Type() != reflect.TypeFor[*time.Time]() { // a time has a form of its own
			return a
		}
		if v.IsNil() {
			return nil
		}
		a = v.Elem().Interface()
	}
	return nil
}

// discard removes an effect whose call was handed back to database/sql (ErrSkip): the statement records it.
func discard(c *call) {
	if c == nil {
		return
	}
	c.x.mu.Lock()
	defer c.x.mu.Unlock()
	for i, e := range c.x.effects {
		if e == c.eff {
			c.x.effects = append(c.x.effects[:i], c.x.effects[i+1:]...)
			break
		}
	}
}

type wStmt struct {
	c     *wConn
	query string
	inner driver.Stmt
}

func (s *wStmt) Close() error {
	if s.inner == nil {
		return nil
	}
	return s.inner.Close()
}

func (s *wStmt) NumInput() int {
	if s.inner == nil {
		return -1
	}
	return s.inner.NumInput()
}

func (s *wStmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.ExecContext(context.Background(), named(args))
}

func (s *wStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.QueryContext(context.Background(), named(args))
}

func named(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, a := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: a}
	}
	return out
}

func values(args []driver.NamedValue) ([]driver.Value, error) {
	out := make([]driver.Value, len(args))
	for i, a := range args {
		if a.Name != "" {
			return nil, errors.New("sql: driver does not support the use of Named Parameters")
		}
		out[i] = a.Value
	}
	return out, nil
}

// CheckNamedValue asks the driver's statement, then its connection, as database/sql does.
func (s *wStmt) CheckNamedValue(nv *driver.NamedValue) error {
	var err error
	if ch, ok := s.inner.(driver.NamedValueChecker); ok {
		err = ch.CheckNamedValue(nv)
	} else {
		err = checkValue(s.c.inner, nv)
	}
	cc, ok := s.inner.(driver.ColumnConverter) //nolint:staticcheck // old drivers
	if err != driver.ErrSkip || !ok {
		return err
	}
	if n := s.inner.NumInput(); n >= 0 && nv.Ordinal > n {
		return nil // one too many: database/sql says so when it has counted them
	}
	if _, ok := nv.Value.(driver.Valuer); ok {
		if nv.Value, err = driver.DefaultParameterConverter.ConvertValue(nv.Value); err != nil {
			return err
		}
	}
	nv.Value, err = cc.ColumnConverter(nv.Ordinal - 1).ConvertValue(nv.Value)
	return err
}

func (s *wStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	call := s.c.begin(ctx, s.query, args)
	if call.replaying() {
		return replayRows(call)
	}
	if err := s.prepare(ctx); err != nil {
		call.end(nil, err)
		return nil, err
	}
	var rows driver.Rows
	var err error
	if q, ok := s.inner.(driver.StmtQueryContext); ok {
		rows, err = q.QueryContext(ctx, args)
	} else if vals, bad := values(args); bad != nil {
		err = bad
	} else {
		rows, err = s.inner.Query(vals) //nolint:staticcheck // fallback for old drivers
	}
	rows, err = recordRows(call, rows, err)
	return s.c.readVersion(ctx, s.query, rows, err)
}

func (s *wStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	call := s.c.begin(ctx, s.query, args)
	if call.replaying() {
		return replayResult(call)
	}
	if err := s.prepare(ctx); err != nil {
		call.end(nil, err)
		return nil, err
	}
	var res driver.Result
	var err error
	if e, ok := s.inner.(driver.StmtExecContext); ok {
		res, err = e.ExecContext(ctx, args)
	} else if vals, bad := values(args); bad != nil {
		err = bad
	} else {
		res, err = s.inner.Exec(vals) //nolint:staticcheck // fallback for old drivers
	}
	return recordResult(call, res, err)
}

// Recording.

// rowsCapture is guarded by its exchange's mu.
type rowsCapture struct {
	columns []string
	rows    [][]any
	total   int64
	more    bool
	nextSet bool // the app moved to another result set: only the first is recorded
	over    bool // no row is kept: the in-flight body budget was spent, or the result has no form in the record
}

type wRows struct {
	driver.Rows
	cap  *rowsCapture // nil: only the version is read
	call *call
	s    *sdkState
	x    *exchange
	// version is set when the query asks the server's version: the first value of its first row goes there.
	version func(said string)
}

// readVersion takes a server's version from the answer when the app asks for it. An ORM does so as it starts, outside any
// request, and database/sql has no other way to learn it.
func (c *wConn) readVersion(ctx context.Context, query string, rows driver.Rows, err error) (driver.Rows, error) {
	s, _ := active(ctx)
	if s == nil || err != nil || len(query) > 64 || !strings.Contains(asciiLower(query), "version") || s.serverVersion(c.target) != "" {
		return rows, err
	}
	key, ok := setupKey(query)
	if !ok || !strings.HasPrefix(key, "select version()") && !strings.HasPrefix(key, "select @@version") && key != "show server_version" {
		return rows, nil
	}
	version := func(said string) { s.noteServerVersion(c.target, strings.TrimPrefix(said, "PostgreSQL ")) }
	if w, ok := rows.(interface{ readsVersion(func(string)) }); ok {
		w.readsVersion(version)
		return rows, nil
	}
	return (&wRows{Rows: rows, version: version}).scanning(), nil
}

func (r *wRows) readsVersion(version func(said string)) { r.version = version }

func recordRows(c *call, rows driver.Rows, err error) (driver.Rows, error) {
	if c == nil {
		return rows, err
	}
	if isErr(err, driver.ErrSkip) {
		discard(c) // database/sql retries another way (prepare); that call records it
		return rows, err
	}
	if err != nil {
		c.end(nil, err)
		return rows, err
	}
	rc := &rowsCapture{columns: rows.Columns()}
	c.end(func() any {
		c.x.mu.Lock()
		defer c.x.mu.Unlock()
		if rc.over {
			return notKept("truncated")
		}
		n := rc.total // rows the app read, recorded or not
		return SQLResponse{Columns: rc.columns, Rows: rc.rows, RowCount: &n, Truncated: rc.more, Types: goTypes(rc.rows)}
	}, nil)
	return (&wRows{Rows: rows, cap: rc, call: c, s: c.s, x: c.x}).scanning(), nil
}

// Optional driver.Rows interfaces: forwarded when the driver has them, else the answers database/sql would use.

func (r *wRows) HasNextResultSet() bool {
	if n, ok := r.Rows.(driver.RowsNextResultSet); ok {
		return n.HasNextResultSet()
	}
	return false
}

func (r *wRows) NextResultSet() error {
	if n, ok := r.Rows.(driver.RowsNextResultSet); ok {
		err := n.NextResultSet()
		if err == nil && r.cap != nil {
			another := len(r.Rows.Columns()) > 0 // a procedure ends with a set that has none
			r.x.mu.Lock()
			// Rows of later sets have other columns: recording them under the first set's names would apply
			// the wrong field rules, and a replay with only the first set would answer something else.
			r.cap.nextSet = true
			if another {
				r.cap.over, r.cap.rows = true, nil
			}
			r.x.mu.Unlock()
		}
		return err
	}
	return io.EOF
}

func (r *wRows) ColumnTypeScanType(i int) reflect.Type {
	if t, ok := r.Rows.(driver.RowsColumnTypeScanType); ok {
		return t.ColumnTypeScanType(i)
	}
	return reflect.TypeFor[any]()
}

func (r *wRows) ColumnTypeDatabaseTypeName(i int) string {
	if t, ok := r.Rows.(driver.RowsColumnTypeDatabaseTypeName); ok {
		return t.ColumnTypeDatabaseTypeName(i)
	}
	return ""
}

func (r *wRows) ColumnTypeLength(i int) (int64, bool) {
	if t, ok := r.Rows.(driver.RowsColumnTypeLength); ok {
		return t.ColumnTypeLength(i)
	}
	return 0, false
}

func (r *wRows) ColumnTypeNullable(i int) (bool, bool) {
	if t, ok := r.Rows.(driver.RowsColumnTypeNullable); ok {
		return t.ColumnTypeNullable(i)
	}
	return false, false
}

func (r *wRows) ColumnTypePrecisionScale(i int) (int64, int64, bool) {
	if t, ok := r.Rows.(driver.RowsColumnTypePrecisionScale); ok {
		return t.ColumnTypePrecisionScale(i)
	}
	return 0, 0, false
}

func (r *wRows) Next(dest []driver.Value) error {
	if err := r.Rows.Next(dest); err != nil {
		return r.ended(err)
	}
	r.keep(dest)
	return nil
}

// ended notes the error that ends the rows.
func (r *wRows) ended(err error) error {
	if err != io.EOF && r.cap != nil && !r.nextSet() {
		r.call.end(nil, err) // it keeps the rows before it
	}
	return err
}

// wantsRow counts a row that is not kept, and reports whether to read the values of this one.
func (r *wRows) wantsRow() bool {
	if r.version != nil {
		return true
	}
	if r.cap == nil {
		return false
	}
	r.x.mu.Lock()
	defer r.x.mu.Unlock()
	c := r.cap
	if c.nextSet {
		return false
	}
	if len(c.rows) >= maxRecordedRows || c.over {
		c.total++
		c.more = true
		return false
	}
	return true
}

// lost says that a row has no form in the record.
func (r *wRows) lost() {
	if r.cap == nil {
		return
	}
	r.x.mu.Lock()
	defer r.x.mu.Unlock()
	if !r.cap.nextSet {
		r.cap.over, r.cap.rows = true, nil
	}
}

// keep records a row, and takes the server's version from it if the app asked for that.
func (r *wRows) keep(dest []driver.Value) {
	if r.version != nil && len(dest) > 0 {
		switch v := dest[0].(type) {
		case string:
			r.version(v)
		case []byte:
			r.version(string(v))
		}
		r.version = nil
	}
	if r.cap == nil {
		return
	}
	r.x.mu.Lock()
	defer r.x.mu.Unlock()
	c := r.cap
	if c.nextSet {
		return
	}
	c.total++
	if len(c.rows) >= maxRecordedRows || c.over {
		c.more = true
		return
	}
	if !r.s.reserve(r.x, rowSize(dest)) {
		c.over, c.rows = true, nil
		return
	}
	row := make([]any, len(dest))
	for i, v := range dest {
		if b, ok := v.([]byte); ok {
			v = append([]byte(nil), b...) // drivers reuse buffers
		}
		row[i] = v
	}
	c.rows = append(c.rows, row)
}

// nextSet reports whether the app reads another result set than the one that is recorded.
func (r *wRows) nextSet() bool {
	r.x.mu.Lock()
	defer r.x.mu.Unlock()
	return r.cap.nextSet
}

// goTypes are the Go types of the columns, "" where a replay finds it from the value: text can be a string or a []byte,
// and a whole number an int64 or a float64.
func goTypes(rows [][]any) []string {
	var out []string
	for n, row := range rows {
		for i, v := range row {
			var name string
			switch v.(type) {
			case nil:
				continue
			case []byte:
				name = "[]byte"
			case float64:
				name = "float64"
			case int64:
				name = "int64"
			default:
				name = "-"
			}
			if out == nil {
				out = make([]string, len(rows[n]))
			}
			if i < len(out) && out[i] != name {
				if out[i] != "" {
					name = "-" // SQLite can give each row another
				}
				out[i] = name
			}
		}
	}
	for i := range out {
		if out[i] == "-" {
			out[i] = ""
		}
	}
	return out
}

// asType is a replayed value in the Go type its column had.
func asType(v driver.Value, name string) driver.Value {
	switch x := v.(type) {
	case string:
		if name == "[]byte" {
			return []byte(x)
		}
		if n, err := strconv.ParseInt(x, 10, 64); err == nil && name == "int64" {
			return n
		}
		if f, err := strconv.ParseFloat(x, 64); err == nil && name == "float64" {
			return f
		}
	case int64:
		if name == "float64" {
			return float64(x)
		}
	}
	return v
}

// rowSize is about how much memory a kept row holds.
func rowSize(row []driver.Value) int {
	n := 64
	for _, v := range row {
		n += 16
		switch x := v.(type) {
		case string:
			n += len(x)
		case []byte:
			n += 24 + len(x)
		}
	}
	return n
}

func recordResult(c *call, res driver.Result, err error) (driver.Result, error) {
	if c == nil {
		return res, err
	}
	if isErr(err, driver.ErrSkip) {
		discard(c)
		return res, err
	}
	if err != nil {
		c.end(nil, err)
		return res, err
	}
	out := SQLResponse{Columns: []string{}, Rows: [][]any{}}
	if res != nil { // else it is the app that must see to it
		if n, e := res.RowsAffected(); e == nil {
			out.RowCount = &n
		}
		if id, e := res.LastInsertId(); e == nil {
			out.LastInsertID = &id
		}
	}
	c.end(out, nil)
	return res, nil
}

// Replay.

func replayRows(c *call) (driver.Rows, error) {
	rec, err := c.recorded()
	rr := &replayedRows{err: io.EOF}
	if err != nil {
		if c.rec == nil || c.rec.Error == "" || len(c.rec.Response) == 0 || string(c.rec.Response) == "null" {
			return nil, err
		}
		rec, rr.err = recordedResponse(c.rec.Response), err // it came after these rows
	}
	var types []string
	if cols, ok := objGet(rec, "columns").([]any); ok {
		for _, col := range cols {
			name := objStr(col, "name")
			if s, ok := col.(string); ok {
				name = s
			}
			rr.columns = append(rr.columns, name)
			types = append(types, objStr(col, "type"))
		}
	}
	if rows, ok := objGet(rec, "rows").([]any); ok {
		for _, row := range rows {
			vals, _ := row.([]any)
			out := make([]driver.Value, len(vals))
			for i, v := range vals {
				if out[i] = driverValue(decodeValue(v)); i < len(types) {
					out[i] = asType(out[i], types[i])
				}
			}
			rr.rows = append(rr.rows, out)
		}
	}
	return rr.scanning(), nil
}

// driverValue turns a decoded JSON value into one database/sql accepts.
func driverValue(v any) driver.Value {
	switch x := v.(type) {
	case nil, int64, float64, bool, []byte, string, time.Time:
		return x
	case *Object, []any:
		return []byte(jsonString(x)) // json/jsonb and array columns scan from their text
	}
	data, _ := json.Marshal(v)
	return string(data)
}

type replayedRows struct {
	columns []string
	rows    [][]driver.Value
	i       int
	err     error // after the last row
}

func (r *replayedRows) Columns() []string { return r.columns }
func (r *replayedRows) Close() error      { return nil }

func (r *replayedRows) Next(dest []driver.Value) error {
	if r.i >= len(r.rows) {
		return r.err
	}
	copy(dest, r.rows[r.i])
	r.i++
	return nil
}

type replayedResult struct {
	rows, id int64
	hasRows  bool
	hasID    bool
}

func (r replayedResult) RowsAffected() (int64, error) {
	if !r.hasRows {
		return 0, errors.New("fidiba replay: rows affected was not recorded")
	}
	return r.rows, nil
}

func (r replayedResult) LastInsertId() (int64, error) {
	if !r.hasID {
		return 0, errors.New("fidiba replay: last insert id was not recorded")
	}
	return r.id, nil
}

func replayResult(c *call) (driver.Result, error) {
	rec, err := c.recorded()
	if err != nil {
		return nil, err
	}
	var r replayedResult
	if n, ok := decodeValue(objGet(rec, "row_count")).(int64); ok {
		r.rows, r.hasRows = n, true
	}
	if n, ok := decodeValue(objGet(rec, "last_insert_id")).(int64); ok {
		r.id, r.hasID = n, true
	}
	return r, nil
}
