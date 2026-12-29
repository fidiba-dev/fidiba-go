# Fidiba SDK for Go

```go
sdk, err := fidiba.Init(fidiba.Options{Service: "shop"}) // mode and key from FIDIBA_MODE, FIDIBA_KEY, FIDIBA_ENV

sql.Register("fidiba-postgres", fidiba.WrapDriver(&pq.Driver{})) // or sql.OpenDB(fidiba.WrapConnector(c))
client := &http.Client{Transport: fidiba.Transport(http.DefaultTransport)}
srv := &http.Server{Addr: ":8080", Handler: fidiba.Middleware(mux)}
go srv.ListenAndServe()

// A program that is killed runs no defer: wait for the signal, end the requests under way, then send what is buffered.
stop, _ := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
<-stop.Done()
end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
defer cancel()
srv.Shutdown(end)
sdk.Shutdown(end)
```

Separate module (Go 1.24+) with one runtime dependency, `github.com/andybalholm/brotli` (pure Go). Go has no safe
global patching, so the app opts in where it matters:

| Piece | Use |
| --- | --- |
| `Middleware` | Inbound `net/http`; route from Go 1.22 `r.Pattern`, or `fidiba.SetRoute(ctx, route)` for other routers |
| `Transport` | Outbound HTTP |
| `WrapDriver`, `WrapConnector` | `database/sql`; use the `*Context` methods with the request context. Replay never dials: a call without a replayed request's context gets an empty answer. |
| `Now`, `Float64`, `IntN`, `NewUUID` | Clock, random and IDs that end up in responses or writes |
| `SlogHandler`, `CaptureError` | Handled errors inside a request |
| `Consumer`, `Job` | Queue messages (recorded, and replayed to the handler) and background jobs |
| [`fidibapgx`](fidibapgx) | pgx's own API: `db := fidibapgx.Wrap(pool)` |
| [`fidibaredis`](fidibaredis) | go-redis: `client.AddHook(fidibaredis.NewHook())` |
| [`fidibagrpc`](fidibagrpc) | gRPC clients, unary and streaming: `grpc.WithChainUnaryInterceptor(fidibagrpc.UnaryClientInterceptor())` |
| `CallDependency` | Any other client (queues, SDKs of other services); a replay needs `FromRecorded` in its options |

A panic that nothing recovers is recorded with its message and stack. Middleware of your own that recovers one answers it before the
SDK can see it, so give it to `CaptureError` there; the record then has the error and not only the status:

```go
defer func() {
	if p := recover(); p != nil {
		if p == http.ErrAbortHandler {
			panic(p) // the handler ends the connection on purpose
		}
		err, ok := p.(error)
		if !ok {
			err = fmt.Errorf("panic: %v", p)
		}
		fidiba.CaptureError(r.Context(), err)
		http.Error(w, "something went wrong", http.StatusInternalServerError)
	}
}()
```

To limit uploads, put the limit outside: `http.MaxBytesHandler(fidiba.Middleware(mux), n)`. `http.MaxBytesReader` works
inside too, but only the server's own `ResponseWriter` lets it end the connection, so the server first reads up to 256 KB
more of the upload before it sends the 413. Middleware outside `Middleware` can read `r.Pattern` after the call, but not
`r.PathValue`, and the `ResponseWriter` inside is not an `http.Pusher` (HTTP/2 push, which browsers have dropped).

`sdk.Flush(ctx)` and `sdk.Shutdown(ctx)` honour the context's deadline. A request that ends before the first answer from
Fidiba waits in memory for it (at most 200 requests), and both calls wait for that answer too, so a short job is recorded: `Shutdown` at the
end of a program, `Flush` at the end of a serverless handler, whose process takes more requests. Bodies encoded with gzip, deflate or
brotli are decoded for the recording only, up to 256 KiB.

The three helpers are modules of their own (`go get github.com/fidiba-dev/fidiba-go/fidibapgx`), so an app gets only the
clients it uses. Each records what the client returns, with the request's context, and in a replay answers from the
recording with the client's own types and errors (`*pgconn.PgError`, `redis.Nil`, a gRPC status). Not recorded: pgx's
`LISTEN`, large objects, and `BEGIN` and `COMMIT` with their errors, and the text of a statement given to `Prepare` (its calls are recorded by name); Redis subscriptions, automatic pipelines and, until you
add the hook to it again, the client that `WithTimeout` returns (go-redis gives it no hooks); gRPC metadata and status details. They are built on
`StartCall`, which is public: use it for a client of your own that `CallDependency` does not suit.

Through `WrapDriver`, a connection that cannot be made is not recorded: `database/sql` makes it before it says for which
query, so a replay reports that query as a new call. Errors of the driver come back with their text only, not their type
(`*pq.Error`). `sql.Conn.Raw` gives the SDK's connection, not the driver's. A value scanned into an `any` can have another
type in a replay: an `int32` is an `int64`, a `float32` or a large `uint64` can be a whole number or text, and times are in
UTC, to the millisecond. A statement prepared outside a request is prepared by a replay when it is first used.

What a pgx replay does not give back exactly: times are kept to the millisecond, and one before the year 1 or after
9999 reads as 2000-01-01; a value of a type your app registers
itself (`RegisterType`: a composite, an array of an enum) is recorded as Postgres sent it and may not scan again; of a
result or a `COPY`, the first 1,000 rows are recorded, and a replay has only those. An argument over 256 KiB is recorded
as `[redacted:too_long]`. A value that redaction replaced and its column's type cannot hold reads as an empty one of
that type (0, false, 2000-01-01, `{}`). A JSON `null` in a JSON column reads as SQL's `NULL`. A `real[]` holds the
decimals Postgres shows (0.1, where a live one read as `[]float64` has 0.10000000149011612), and a row in a row (`SELECT
ROW(...)`, or an array of them) does not scan again. Of a `*pgconn.PgError` its severity, code, message
and constraint name come back. A `uuid` read as `[]byte` is its text, and a `jsonb` so read loses Postgres' spacing.
`pgconn.Timeout` does not know a recorded timeout; `errors.Is(err,
context.DeadlineExceeded)` does. A response too large to record, or that had not come when the request ended, is an
error in a replay, not an empty answer, and so is reading further than the recorded app did (not through `WrapDriver`:
there the rows just end).

Of Redis, commands about the connection (`CLIENT ID`, `SELECT`) are not recorded: in a replay they succeed with an empty
answer. A cluster client or a ring also needs `NewClient: fidibaredis.NewClient` in its options, or what `Watch` and
`ForEachMaster` do is not recorded and reaches Redis in a replay. There a cluster has one master; `CLUSTER SLOTS`, which its client also
sends by itself, is not recorded.

What a goroutine does after its request has ended is not recorded, and in a replay goes to the client as it is.

A queue consumer wraps its handler and passes each message's bytes, which are JSON:

```go
onOrder := fidiba.Consumer("orders", func(ctx context.Context, o Order) error { ... })
if fidiba.Replaying() {
	select {} // Fidiba delivers the messages: leave the broker alone and stay up
}
for msg := range messages {
	if err := onOrder(ctx, msg.Value); err != nil {
		// retry, or put it aside, as you do now
	}
}
```

Leave `FIDIBA_ENV` unset to take the environment from the source token in `FIDIBA_KEY`. With no mode set either, the SDK starts in production
mode and follows the token's environment once the first config arrives. A `FIDIBA_MODE` you set always wins. Fidiba
refuses recordings from another environment than the token's, and the SDK then says so in the app's log.

Redaction: secrets and personal data are found by field name and in text, always;
[these fields are covered](https://fidiba.dev/docs/data/#which-fields-are-covered). Add your own with
`capture.redact.fields` in fidiba.yaml, or `Policy{Fields: []string{"$.patient.notes", "column:memo"}}`.

Names: `Policy{Names: true}` (or `capture.redact.names: true` in fidiba.yaml) also looks for people's names in free text.
It finds common names, not every name.

Coverage mode (impact index): in replay mode with
`FIDIBA_COVERAGE_DIR` set, the SDK records which of the app's functions each replayed request ran. Go has no runtime
hook, so the app must be built with coverage instrumentation, and that is opt-in: the coverage runner passes
`--build-arg FIDIBA_COVERAGE=1` to your Dockerfile's build, which builds with `-cover` only when it is set (your
normal builds are unchanged):

```dockerfile
ARG FIDIBA_COVERAGE
RUN go build ${FIDIBA_COVERAGE:+-cover -covermode=atomic -coverpkg=./...} -o /app .
```

Build a package (`go build .` or `go build ./cmd/server`), not a list of files: `-coverpkg=./...` then instruments
every package of the module. The runner copies the commit's source into the container (`FIDIBA_GO_SOURCE`, default
`FIDIBA_APP_ROOT`). Without such a build coverage does not start (one warning, a startup line saying why, and every
request replayed).
Call `Init` from `main` (not a package `init`), and `Shutdown` on a clean exit (it writes the last line). Outside
coverage mode it costs one environment read.

## Settings

Each is a field of `Options`, and most can be an environment variable, which wins. `Init` reads the environment once, and leaves out space and line breaks around a value.

| `Options` | Environment | Default | |
| --- | --- | --- | --- |
| `Mode` | `FIDIBA_MODE` | from the key and the environment, `off` without a key | `record`, `production`, `replay` or `off` |
| `Key` | `FIDIBA_KEY` | | Source token, from the console's Traffic and data page. API keys, and the CLI's `FIDIBA_TOKEN`, do not work here |
| `Env` | `FIDIBA_ENV` | the key's | Environment name. It must be the key's |
| `Service` | `FIDIBA_SERVICE` | `OTEL_SERVICE_NAME`, `app` | Service name |
| `CommitSHA` | `FIDIBA_COMMIT_SHA` | `GITHUB_SHA` | The commit the app runs |
| `Endpoint` | `FIDIBA_ENDPOINT` | `https://ingest.fidiba.dev` | Where to send: `https`, or `http` on this machine only |
| `Exporters`, `NoFidiba` | `FIDIBA_EXPORTERS` | `fidiba` | `Exporters` adds OTLP/HTTP backends and `NoFidiba` leaves Fidiba out; the variable lists every destination: `fidiba` and base URLs, separated by commas. One of your own takes masked records only, and masking needs a key: `FIDIBA_KEY`, or `FIDIBA_PSEUDONYM_KEY` |
| `Sample` | `FIDIBA_SAMPLE` | 1 | Share of requests watched, 0 to 1. For none, set the variable to `0` or use `Routes`: a `Sample` of 0 is the default |
| `Routes` | | | Share by path, `{"/health": 0}`; longer globs are tried first |
| `RepeatSample` | `FIDIBA_REPEAT_SAMPLE` | 0.1, in production 0.001 | Chance that a repeat of a known shape is sent in full and not only counted |
| `Bodies` | | on | Record request and response bodies |
| `SlowMS` | `FIDIBA_SLOW_MS` | | A request slower than this many milliseconds is a failure; 0: off |
| `Fail4xxRoutes` | | | Paths where a 4xx answer is a failure |
| `Policy` | | | More to mask: `Fields` (`$.customer.tax_id`, `column:tax_id`, `header:x-internal`, `query:ref`; any other form turns bodies off), `Patterns`, `Names`; `Keep` lists names that are not personal data. Masking is always on |
| `MaxBodyBytes` | | 256 KiB | Most kept of one body |
| `QueueBytes` | | 16 MiB | Most kept in memory to send |
| `NoRemoteConfig` | | `false` | Do not follow the console's capture settings, which can only narrow these. They bring the key that masking needs, so then set `FIDIBA_PSEUDONYM_KEY`, or only counts are sent |
| `Debug` | `FIDIBA_DEBUG` | off | `1` logs every failed request to Fidiba and every dropped record |
| | `FIDIBA_PSEUDONYM_KEY` | | A key for pseudonyms, 32 bytes or more in base64, for a run that cannot ask Fidiba for the workspace's: without one of the two only counts are sent |
| `ReplayFile`, `ReplayOutput` | `FIDIBA_REPLAY_FILE`, `FIDIBA_REPLAY_OUTPUT` | | Replay mode; Fidiba sets them |
| | `FIDIBA_JOB_PORT` | | Replay mode: the port that a worker without HTTP takes its recorded messages on; Fidiba sets it |
| `OutDir` | `FIDIBA_OUT` | | Write recordings to this directory; the CLI sets it. With a key they are sent as well, all but requests that end before Fidiba's first answer: those are only written |

The SDK writes to the standard logger one line when something starts to go wrong and one when all of it works again: a mode is set but no key, there is no key to mask with, the key is refused or gives no usable settings, Fidiba cannot be reached (requests are then kept in memory, up to the queue's size, and sent once it answers), it answers with a redirect or refuses the records, or the last flush runs out of time. With neither a key nor a mode it is off and says nothing, unless something else says that the app is to use it: another backend to send to (that needs a mode), an empty `FIDIBA_KEY`, `FIDIBA_ENV`, `FIDIBA_DEBUG=1`, `FIDIBA_API_KEY`, or a source token in the CLI's `FIDIBA_TOKEN`: the SDK reads `FIDIBA_KEY`. It never raises an error in your app.

## Removing the SDK

1. Turn it off without a deploy of new code: `FIDIBA_MODE=off` and a restart, or the capture switch on the console's **Traffic and data** page, which works within a minute.
2. Take out `Init` and each piece of the table at the top: serve `mux` and not `Middleware(mux)`, use the driver, client or pool that you wrapped, `time.Now` for `fidiba.Now`, and so on; the compiler finds what is left. Then `go mod tidy`.
3. Take `FIDIBA_KEY` and the other `FIDIBA_` variables out of the app's environment, and revoke the source token on **Traffic and data**. Recordings are deleted after 7 days by default; those of failing requests after 30, and the example request of an incident that keeps happening after 56 at most. A shorter limit that your workspace sets covers all of them, and deleting the workspace deletes everything within 24 hours.

Tests: `go test ./...` (shared vectors, a record/replay round trip, and coverage mode against a fixture app built with
`-cover`; `-short` skips the builds). Overhead: `go test -cpu 1 -run=^$ -bench=Overhead`.

This repository is written by a release. Development happens elsewhere, so changes made here are lost.
