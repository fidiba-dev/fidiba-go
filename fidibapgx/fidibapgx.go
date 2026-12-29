// Package fidibapgx records and replays the queries an app makes with pgx's own API (github.com/jackc/pgx/v5). With
// database/sql, wrap the driver with fidiba.WrapDriver instead.
//
//	pool, err := pgxpool.New(ctx, dsn)
//	db := fidibapgx.Wrap(pool)
//	rows, err := db.Query(ctx, "SELECT ...", id) // with the request's context
//
// In replay mode, calls made for a replayed request are answered from the recording, others get an empty answer, and none
// reaches the database. A pgxpool.Pool connects when it is first used, so the app starts without one; pgx.Connect does
// not.
package fidibapgx

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	fidiba "github.com/fidiba-dev/fidiba-go"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Querier is what *pgxpool.Pool, *pgxpool.Conn, *pgx.Conn and pgx.Tx have in common.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Begin(ctx context.Context) (pgx.Tx, error)
	SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults
	CopyFrom(ctx context.Context, table pgx.Identifier, columns []string, src pgx.CopyFromSource) (int64, error)
}

// DB is a Querier whose calls are recorded and replayed. It is as safe for concurrent use as what it wraps.
type DB struct {
	q      Querier
	target string
}

// Wrap returns q with its calls recorded and replayed. Close, Acquire and the like stay with q.
func Wrap(q Querier) *DB {
	switch x := q.(type) {
	case *DB:
		if x != nil {
			return x
		}
	case *tx: // of a wrapped DB
		if x != nil {
			return &x.DB
		}
	}
	if q == nil || reflect.ValueOf(q).Kind() == reflect.Pointer && reflect.ValueOf(q).IsNil() {
		return &DB{q: absent{}} // nothing to connect to, in replay mode
	}
	return &DB{q: q, target: databaseOf(q)}
}

// absent stands for a database that is not there. In a replay every call is answered before it gets here.
type absent struct{}

var errAbsent = errors.New("fidiba: no database: Wrap was given nil outside a replay")

func (absent) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, errAbsent
}
func (absent) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return &replayedRows{err: errAbsent, closed: true}, errAbsent
}
func (absent) QueryRow(context.Context, string, ...any) pgx.Row {
	return row{&replayedRows{err: errAbsent, closed: true}}
}
func (absent) Begin(context.Context) (pgx.Tx, error) { return nil, errAbsent }
func (absent) SendBatch(context.Context, *pgx.Batch) pgx.BatchResults {
	return &batchResults{err: errAbsent}
}
func (absent) CopyFrom(context.Context, pgx.Identifier, []string, pgx.CopyFromSource) (int64, error) {
	return 0, errAbsent
}

// databaseOf is the name of the database q is connected to.
func databaseOf(q Querier) string {
	switch x := q.(type) {
	case *pgxpool.Pool:
		return x.Config().ConnConfig.Database
	case interface{ Conn() *pgx.Conn }:
		return databaseOf(x.Conn())
	case *pgx.Conn:
		return x.Config().Database
	}
	return ""
}

func (d *DB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	call := d.start(ctx, sql, args)
	if call.Replaying() {
		rows := replayed(call)
		rows.Close()
		return rows.tag, rows.err
	}
	tag, err := d.q.Exec(ctx, sql, args...)
	endExec(call, tag, err)
	return tag, err
}

func (d *DB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	call := d.start(ctx, sql, args)
	if call.Replaying() {
		rows := replayed(call)
		return rows, rows.err
	}
	rows, err := d.q.Query(ctx, sql, args...)
	return record(call, rows, err), err
}

func (d *DB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	rows, err := d.Query(ctx, sql, args...) // pgx puts the error in the rows
	if rows == nil {
		rows = &replayedRows{err: err}
	}
	return row{rows}
}

// Begin starts a transaction. The statements in it are recorded; begin, commit and rollback are not.
func (d *DB) Begin(ctx context.Context) (pgx.Tx, error) { return d.BeginTx(ctx, pgx.TxOptions{}) }

// BeginTx is Begin with options. A pgx.Tx, whose nested transactions take none, ignores them.
func (d *DB) BeginTx(ctx context.Context, o pgx.TxOptions) (pgx.Tx, error) {
	if fidiba.InReplay(ctx) {
		return &tx{DB: DB{q: absent{}, target: d.target}}, nil
	}
	var inner pgx.Tx
	var err error
	if b, ok := d.q.(interface {
		BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
	}); ok {
		inner, err = b.BeginTx(ctx, o)
	} else {
		inner, err = d.q.Begin(ctx)
	}
	if err != nil {
		return nil, err
	}
	return &tx{DB: DB{q: inner, target: d.target}, inner: inner}, nil
}

// Ping checks the connection. In replay mode there need not be one, so it succeeds.
func (d *DB) Ping(ctx context.Context) error {
	if fidiba.Replaying() {
		return nil
	}
	if p, ok := d.q.(interface{ Ping(context.Context) error }); ok {
		return p.Ping(ctx)
	}
	return nil
}

// CopyFrom is recorded as a COPY statement with the rows it loads as its parameters, up to maxRows of them.
func (d *DB) CopyFrom(ctx context.Context, table pgx.Identifier, columns []string, src pgx.CopyFromSource) (int64, error) {
	sql := "COPY " + table.Sanitize() + " (" + quoted(columns) + ") FROM STDIN"
	tee := &copySource{CopyFromSource: src, sql: sql, columns: columns}
	call := fidiba.StartCall(ctx, fidiba.CallStart{Kind: "sql", Target: d.target, Key: fidiba.SQLKey(sql), Request: tee.request})
	if call == nil {
		return d.q.CopyFrom(ctx, table, columns, src)
	}
	tee.call = call
	if call.Replaying() {
		// The rows are the app's own: read them all, as the database would.
		var failed error
		for failed == nil && tee.Next() {
			_, failed = tee.Values()
		}
		if failed == nil {
			failed = tee.Err()
		}
		rows := replayed(call)
		rows.Close()
		if rows.err != nil || failed != nil {
			return 0, cmp.Or(rows.err, failed) // recorded, it is the server's word on the source's error
		}
		return rows.tag.RowsAffected(), nil
	}
	n, err := d.q.CopyFrom(ctx, table, columns, tee)
	endExec(call, pgconn.NewCommandTag(fmt.Sprintf("COPY %d", n)), err)
	return n, err
}

func quoted(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = pgx.Identifier{n}.Sanitize()
	}
	return strings.Join(out, ", ")
}

// start begins the call of a statement. It records named arguments as numbered ones, which it can tell the columns of.
func (d *DB) start(ctx context.Context, sql string, args []any) *fidiba.Call {
	if !fidiba.Captured(ctx) {
		return nil
	}
	if len(args) > 0 {
		// Options come first, then a rewriter or the arguments (pgx.Conn.Query).
		i := 0
		for i < len(args) && isOption(args[i]) {
			i++
		}
		if i < len(args) {
			switch named := args[i].(type) {
			case pgx.NamedArgs, pgx.StrictNamedArgs:
				if s, a, err := named.(pgx.QueryRewriter).RewriteQuery(ctx, nil, sql, args[i+1:]); err == nil {
					sql, args = s, append(args[:i:i], a...)
				}
			}
		}
	}
	return fidiba.StartCall(ctx, fidiba.CallStart{Kind: "sql", Target: d.target, Request: fidiba.SQLRequest{SQL: sql, Params: params(args)}})
}

func isOption(arg any) bool {
	switch arg.(type) {
	case pgx.QueryResultFormats, pgx.QueryResultFormatsByOID, pgx.QueryExecMode:
		return true
	}
	return false
}

type tx struct {
	DB
	inner  pgx.Tx // nil in a replayed request
	closed bool   // of a replayed one
}

func (t *tx) Commit(ctx context.Context) error {
	if t.inner != nil {
		return t.inner.Commit(ctx)
	}
	return t.close()
}

func (t *tx) Rollback(ctx context.Context) error {
	if t.inner != nil {
		return t.inner.Rollback(ctx)
	}
	return t.close()
}

func (t *tx) close() error {
	if t.closed {
		return pgx.ErrTxClosed
	}
	t.closed = true
	return nil
}

// LargeObjects are not recorded, and there are none in a replayed request.
func (t *tx) LargeObjects() pgx.LargeObjects {
	if t.inner == nil {
		return pgx.LargeObjects{}
	}
	return t.inner.LargeObjects()
}

func (t *tx) Prepare(ctx context.Context, name, sql string) (*pgconn.StatementDescription, error) {
	if t.inner == nil {
		return &pgconn.StatementDescription{Name: name, SQL: sql}, nil
	}
	return t.inner.Prepare(ctx, name, sql)
}

// Conn is the connection, or nil in a replayed request.
func (t *tx) Conn() *pgx.Conn {
	if t.inner == nil {
		return nil
	}
	return t.inner.Conn()
}

// SendBatch records each query of the batch as a call of its own.
func (d *DB) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	r := &batchResults{queries: b.QueuedQueries}
	for _, q := range b.QueuedQueries {
		call := d.start(ctx, q.SQL, q.Arguments)
		if call == nil {
			return d.q.SendBatch(ctx, b)
		}
		r.calls = append(r.calls, call)
	}
	if !fidiba.InReplay(ctx) {
		r.inner = d.q.SendBatch(ctx, b)
	}
	return r
}

type batchResults struct {
	inner   pgx.BatchResults // nil in a replayed request
	queries []*pgx.QueuedQuery
	calls   []*fidiba.Call
	next    int
	last    pgx.Rows // of the latest Query, which can fail as they are read
	err     error    // what ended the batch: every query left fails with it. Live, pgx keeps it, until Close.
	closed  bool
}

var errNoResult = errors.New("no more results in batch")

func (r *batchResults) call() *fidiba.Call {
	if r.next >= len(r.calls) {
		return nil
	}
	r.next++
	return r.calls[r.next-1]
}

func (r *batchResults) Exec() (pgconn.CommandTag, error) {
	call := r.call()
	if r.inner != nil {
		tag, err := r.inner.Exec()
		endExec(call, tag, err)
		return tag, err
	}
	rows := r.replay(call)
	rows.Close()
	if rows.err == nil || !strings.HasPrefix(rows.err.Error(), "unexpected pipeline result: ") {
		r.fail(rows.err) // pgx goes on after an Exec of a comment, though not after a Query of one
	}
	return rows.tag, rows.err
}

func (r *batchResults) Query() (pgx.Rows, error) {
	call := r.call()
	if r.inner != nil {
		rows, err := r.inner.Query()
		r.last = record(call, rows, err)
		return r.last, err
	}
	rows := r.replay(call)
	r.fail(rows.err)
	r.last = rows
	return rows, rows.err
}

func (r *batchResults) QueryRow() pgx.Row {
	rows, _ := r.Query()
	return row{rows}
}

func (r *batchResults) fail(err error) {
	if r.err == nil && (err == nil || err.Error() != errNoResult.Error()) { // for which pgx does not fail it either

		r.err = err
	}
}

// failLate fails the batch if its latest rows did.
func (r *batchResults) failLate() {
	if r.last != nil {
		r.fail(r.last.Err())
	}
}

// replay is the recorded result of the batch's next query. After one failed, the rest fail as it did.
func (r *batchResults) replay(call *fidiba.Call) *replayedRows {
	r.failLate()
	switch {
	case r.err != nil:
		return &replayedRows{err: r.err, closed: true}
	case call == nil || r.closed:
		return &replayedRows{err: errNoResult, closed: true}
	}
	return replayed(call)
}

// Close reads what is left, running the queued callbacks, which take their results from r.
func (r *batchResults) Close() error {
	r.failLate()
	if r.closed {
		return r.err
	}
	if r.inner != nil {
		return r.closeLive()
	}
	for r.err == nil && r.next < len(r.queries) {
		r.fail(r.read(r.queries[r.next].Fn))
	}
	r.closed = true
	return r.err
}

// read runs a queued callback, or does without one what pgx does.
func (r *batchResults) read(fn func(pgx.BatchResults) error) error {
	if fn != nil {
		return fn(r)
	}
	_, _ = r.Exec() // an error of the batch's is kept where it is looked for: in r.err, or live by pgx
	return nil
}

// closeLive has pgx decide which callbacks run, and what the batch's error is. They get r, and the app's batch keeps
// them as they were.
func (r *batchResults) closeLive() error {
	for _, q := range r.queries {
		fn := q.Fn
		q.Fn = func(pgx.BatchResults) error { return r.read(fn) }
		defer func() { q.Fn = fn }()
	}
	err := r.inner.Close()
	r.err, r.closed = err, true
	for _, call := range r.calls[min(r.next, len(r.calls)):] {
		call.End(nil, r.err) // never run: an earlier one failed
	}
	return err
}
