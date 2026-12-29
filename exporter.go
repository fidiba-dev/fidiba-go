package fidiba

// Export queue: OTLP/HTTP JSON logs to Fidiba ingest plus optional fan-out (spec/wire-format.md).
// Fail-open: never blocks a request; bounded; drops oldest first and reports every drop as a gap.

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SDKVersion is sent as fidiba.sdk.version.
const SDKVersion = "0.1.0-rc.1"

const (
	maxBatchBytes = 1 << 20
	maxBatchItems = 512
	reservedBytes = 1 << 20
)

type exportItem struct {
	typ    string
	body   string
	ts     int64 // ms
	fanned bool  // already offered to the fan-out targets: a retried batch is not sent to them again
}

// exportBatch is the records of one request. A batch that was not accepted is sent again as it is, under the same id:
// ingest may have stored it although its answer was lost, and counts each id once. It can lose records in between
// (evict), never gain any.
type exportBatch struct {
	id     string
	items  []exportItem
	totals map[string]int64 // gap records: the drops they stand for
}

type exporter struct {
	targets  []Exporter
	resource map[string]string
	maxBytes int
	debug    bool
	client   *http.Client

	mu       sync.Mutex
	queue    []exportItem
	priority []exportItem
	retry    *exportBatch // to send again, before anything newer
	bytes    int          // of what is queued and what is to be sent again
	gaps     map[string]int64
	sent     int64

	// flushSem serialises flushes; a channel so a caller's ctx can stop the wait.
	flushSem chan struct{}
	// gapBatch is the gap records under way, until ingest accepts them (flushSem).
	gapBatch *exportBatch
	// Consecutive failed flushes to the primary target, and when the next background attempt may start.
	failures int
	retryAt  time.Time
	// waitUntil: ingest asked not to be called before this (Retry-After).
	waitUntil time.Time
	// fanout counts posts in flight per secondary target (at most 2): a slow target never holds up Fidiba.
	fanout  []atomic.Int32
	fanWG   sync.WaitGroup // fan-out posts in flight; close waits for them (bounded by its ctx)
	trouble trouble

	started bool
	bgCtx   context.Context
	cancel  context.CancelFunc
	wake    chan struct{}
	stop    chan struct{}
	done    chan struct{}
}

func newExporter(targets []Exporter, resource map[string]string, maxBytes int, debug bool) *exporter {
	bg, cancel := context.WithCancel(context.Background())
	return &exporter{
		targets: targets, resource: resource, maxBytes: maxBytes, debug: debug,
		client:   newIngestClient(),
		gaps:     map[string]int64{},
		flushSem: make(chan struct{}, 1),
		fanout:   make([]atomic.Int32, len(targets)),
		bgCtx:    bg, cancel: cancel,
		wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{}),
	}
}

func (e *exporter) start(interval time.Duration) {
	e.started = true
	go func() {
		defer close(e.done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-e.stop:
				return
			case <-t.C:
			case <-e.wake:
			}
			e.flush(e.bgCtx, false, false)
		}
	}()
}

// close stops the background loop, cancelling a flush in progress; it waits at most until ctx is done.
func (e *exporter) close(ctx context.Context) {
	select {
	case <-e.stop:
		return
	default:
		close(e.stop)
	}
	e.cancel()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		if e.started {
			<-e.done
		}
		e.fanWG.Wait()
		e.client.CloseIdleConnections()
	}()
	select {
	case <-ended:
	case <-ctx.Done():
	}
}

func (e *exporter) pending() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.waiting()
}

// waiting is pending with e.mu held.
func (e *exporter) waiting() int {
	n := len(e.queue) + len(e.priority)
	if e.retry != nil {
		n += len(e.retry.items)
	}
	return n
}

// pressured: more than half full, so samples become counts.
func (e *exporter) pressured() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.bytes > e.maxBytes/2
}

// nearlyFull: new shapes become counts too.
func (e *exporter) nearlyFull() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return float64(e.bytes) > float64(e.maxBytes)*0.9
}

func (e *exporter) gapTotals() map[string]int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]int64, len(e.gaps))
	for k, v := range e.gaps {
		out[k] = v
	}
	return out
}

func (e *exporter) noteDrop(reason string, n int64) {
	e.mu.Lock()
	e.gaps[reason] += n
	e.mu.Unlock()
	e.logDrop(reason, n)
}

func (e *exporter) logDrop(reason string, n int64) {
	if e.debug && n > 0 {
		say("dropped %d (%s)", n, reason)
	}
}

// connected reports whether records go anywhere.
func (e *exporter) connected() bool { return len(e.targets) > 0 }

// enqueue queues a record. Priority records (counts) use the reserved room and are dropped last.
func (e *exporter) enqueue(typ string, record any, priority bool) {
	if !e.connected() {
		return
	}
	data, err := json.Marshal(record)
	if err != nil {
		e.noteDrop("redaction_failed", 1)
		return
	}
	body := string(data)
	limit := e.maxBytes
	if !priority {
		limit -= min(reservedBytes, e.maxBytes/8)
	}
	if len(body) > limit {
		e.noteDrop("record_too_large", 1)
		return
	}
	e.mu.Lock()
	it := exportItem{typ: typ, body: body, ts: time.Now().UnixMilli()}
	if priority {
		e.priority = append(e.priority, it)
	} else {
		e.queue = append(e.queue, it)
	}
	e.bytes += len(body)
	evicted := e.evict()
	big := e.waiting() >= 256 || e.bytes > maxBatchBytes
	e.mu.Unlock()
	e.logDrop("queue_full", evicted)
	if big {
		select {
		case e.wake <- struct{}{}:
		default:
		}
	}
}

// evict keeps to the byte bound: exchanges go first, oldest first, then counts. It returns how many records went. e.mu is
// held.
func (e *exporter) evict() (n int64) {
	for e.bytes > e.maxBytes {
		var again []exportItem
		if e.retry != nil {
			again = e.retry.items
		}
		var old exportItem
		if i := slices.IndexFunc(again, func(it exportItem) bool { return it.typ == "exchange" }); i >= 0 {
			old = again[i] // before Delete clears it
			e.retry.items = slices.Delete(again, i, i+1)
		} else if len(e.queue) > 0 {
			old = pop(&e.queue)
		} else if len(again) > 0 {
			old = pop(&e.retry.items)
		} else if len(e.priority) > 0 {
			old = pop(&e.priority)
		} else {
			break
		}
		e.bytes -= len(old.body)
		e.gaps["queue_full"]++
		n++
	}
	if e.retry != nil && len(e.retry.items) == 0 {
		e.retry = nil
	}
	return n
}

// pop takes the first of q, and lets go of it: what is left shares its memory.
func pop(q *[]exportItem) exportItem {
	it := (*q)[0]
	(*q)[0] = exportItem{}
	if *q = (*q)[1:]; len(*q) == 0 {
		*q = nil
	}
	return it
}

// takeBatch is the batch to send next: the one to send again first, whole.
func (e *exporter) takeBatch() *exportBatch {
	e.mu.Lock()
	defer e.mu.Unlock()
	if again := e.retry; again != nil {
		e.retry = nil
		for _, it := range again.items {
			e.bytes -= len(it.body)
		}
		return again
	}
	var batch []exportItem
	n := 0
	for _, q := range []*[]exportItem{&e.priority, &e.queue} {
		for len(*q) > 0 && (len(batch) == 0 || n+len((*q)[0].body) <= maxBatchBytes) && len(batch) < maxBatchItems {
			it := pop(q)
			n += len(it.body)
			e.bytes -= len(it.body)
			batch = append(batch, it)
		}
	}
	return &exportBatch{id: newID(), items: batch}
}

// keep holds on to a batch that could not be sent, within the byte bound.
func (e *exporter) keep(batch *exportBatch) {
	e.mu.Lock()
	for i := range batch.items {
		batch.items[i].fanned = true
		e.bytes += len(batch.items[i].body)
	}
	e.retry = batch
	evicted := e.evict()
	e.mu.Unlock()
	e.logDrop("queue_full", evicted)
}

func (e *exporter) failed() {
	e.failures++
	e.retryAt = time.Now().Add(min(30*time.Second, time.Second<<min(e.failures, 5)))
}

// flush sends gaps first (cleared only once ingest accepts them), then queued records. force ignores the backoff after a
// failure (explicit Flush); last, for a process that ends, also a wait that ingest asked for. It returns when ctx is
// done, and says whether it was through before.
func (e *exporter) flush(ctx context.Context, force, last bool) bool {
	if len(e.targets) == 0 {
		return true
	}
	select {
	case e.flushSem <- struct{}{}:
	default:
		select {
		case e.flushSem <- struct{}{}:
		case <-ctx.Done():
			return false
		}
	}
	defer func() { <-e.flushSem }()
	now := time.Now()
	if (!force && now.Before(e.retryAt)) || (!last && now.Before(e.waitUntil)) {
		return true
	}
	// Drops noted while a gap record is under way wait for the next one: the record keeps its numbers for as long as it
	// is sent under the same id.
	if e.gapBatch == nil {
		if totals := e.gapTotals(); len(totals) > 0 {
			gap := &exportBatch{id: newID(), totals: totals}
			for reason, n := range totals {
				body, _ := json.Marshal(map[string]any{"schema_version": 1, "dropped": n, "reason": reason, "window_start": now.UTC().Format("2006-01-02T15:04:05.000Z")})
				gap.items = append(gap.items, exportItem{typ: "gap", body: string(body), ts: now.UnixMilli()})
			}
			e.gapBatch = gap
		}
	}
	if gap := e.gapBatch; gap != nil {
		if e.post(ctx, gap) == postRetry {
			e.failed()
			return ctx.Err() == nil
		}
		// Accepted, or refused, when sending them again would not help.
		e.gapBatch = nil
		e.mu.Lock()
		for reason, n := range gap.totals {
			if left := e.gaps[reason] - n; left > 0 {
				e.gaps[reason] = left
			} else {
				delete(e.gaps, reason)
			}
		}
		e.mu.Unlock()
	}
	for e.pending() > 0 {
		batch := e.takeBatch()
		switch e.post(ctx, batch) {
		case postOK:
			e.mu.Lock()
			e.sent += int64(len(batch.items))
			e.mu.Unlock()
			e.failures = 0
		case postRetry:
			// Outage, overload or a cancelled flush: keep the records (the queue absorbs it) and back off.
			e.keep(batch)
			e.failed()
			return ctx.Err() == nil
		default:
			e.noteDrop("export_failed", int64(len(batch.items))) // rejected (4xx): sending it again would not help
			return true
		}
	}
	return true
}

type postResult int

const (
	postOK postResult = iota
	postRetry
	postRejected
)

// post sends one batch. Only the first target (Fidiba, when configured) is awaited and decides the result;
// fan-out targets get one fire-and-forget attempt each, at most two in flight per target.
func (e *exporter) post(ctx context.Context, batch *exportBatch) postResult {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, 3)
	_, _ = zw.Write(e.otlp(batch.id, batch.items))
	if zw.Close() != nil {
		return postRejected
	}
	payload := buf.Bytes()
	// Fan-out gets each exchange and counts record once (gaps are Fidiba's own health records), whatever the
	// primary answers: a retried batch is not sent to the team's backend again.
	var fresh []exportItem
	if len(e.targets) > 1 {
		for _, it := range batch.items {
			if !it.fanned && it.typ != "gap" {
				fresh = append(fresh, it)
			}
		}
	}
	fanPayload := payload
	if len(fresh) > 0 && len(fresh) != len(batch.items) {
		var fb bytes.Buffer
		fz, _ := gzip.NewWriterLevel(&fb, 3)
		_, _ = fz.Write(e.otlp(batch.id, fresh))
		if fz.Close() != nil {
			fresh = nil
		}
		fanPayload = fb.Bytes()
	}
	for i := 1; i < len(e.targets) && len(fresh) > 0; i++ {
		if e.fanout[i].Add(1) > 2 {
			e.fanout[i].Add(-1)
			continue
		}
		e.fanWG.Add(1)
		go func(i int) {
			defer e.fanWG.Done()
			defer e.fanout[i].Add(-1)
			c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			res, err := e.send(c, e.targets[i], fanPayload)
			e.logFailure(e.targets[i], res, err)
		}(i)
	}
	to := e.targets[0].URL
	reason, again := "", true
	for attempt := 0; attempt < 2 && again; attempt++ {
		res, err := e.send(ctx, e.targets[0], payload)
		if err != nil && ctx.Err() != nil {
			return postRetry // the flush ran out of time, which says nothing about ingest
		}
		e.logFailure(e.targets[0], res, err)
		if err != nil {
			reason = why(err)
		} else {
			// Redirects are not followed, and a key can be refused: the address or the key may be fixed without a new
			// build of the app, so the records are kept.
			switch status := res.StatusCode; {
			case status >= 200 && status < 300:
				e.trouble.ends("export")
				return postOK
			case isRedirect(status):
				e.trouble.begins("export", "redirect", redirectMessage(to, res))
				return postRetry
			case status == http.StatusUnauthorized || status == http.StatusForbidden:
				e.trouble.begins("export", "key", fmt.Sprintf("%s rejected its credentials (HTTP %d): check FIDIBA_KEY, which takes a source token, or the exporter's headers if this is your own backend; nothing is sent until it is fixed", originOf(to), status))
				return postRetry
			case status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests:
				e.trouble.begins("export", "refused", fmt.Sprintf("%s refuses records (HTTP %d), and they are dropped: check FIDIBA_ENDPOINT, or the exporter's URL if this is your own backend", originOf(to), status))
				return postRejected
			}
			reason = fmt.Sprintf("HTTP %d", res.StatusCode)
			wait := retryAfter(res.Header)
			if wait > 0 {
				e.waitUntil = time.Now().Add(wait)
			}
			again = wait == 0 && res.StatusCode != http.StatusTooManyRequests
		}
		if attempt == 0 && again {
			select {
			case <-ctx.Done():
				return postRetry
			case <-time.After(againAfter):
			}
		}
	}
	e.trouble.begins("export", "unreachable", fmt.Sprintf("cannot send to %s (%s); records are kept in memory, up to a limit, and sent once it answers. The app is not affected", originOf(to), reason))
	return postRetry
}

// logFailure: with FIDIBA_DEBUG=1 every export that fails is in the log.
func (e *exporter) logFailure(t Exporter, res *http.Response, err error) {
	switch {
	case !e.debug:
	case err != nil:
		say("export to %s failed: %s", originOf(t.URL), why(err))
	case res.StatusCode < 200 || res.StatusCode >= 300:
		say("export to %s failed: HTTP %d", originOf(t.URL), res.StatusCode)
	}
}

// send returns the answer without its body.
func (e *exporter) send(ctx context.Context, t Exporter, payload []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(t.URL, "/")+"/v1/logs", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("content-encoding", "gzip")
	for k, v := range t.Headers {
		req.Header.Set(k, v)
	}
	res, err := e.client.Do(req)
	if err != nil {
		return nil, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	res.Body.Close()
	return res, nil
}

func (e *exporter) otlp(id string, batch []exportItem) []byte {
	type kv struct {
		Key   string            `json:"key"`
		Value map[string]string `json:"value"`
	}
	attrs := func(m map[string]string) []kv {
		out := make([]kv, 0, len(m))
		for k, v := range m {
			out = append(out, kv{k, map[string]string{"stringValue": v}})
		}
		return out
	}
	records := make([]map[string]any, len(batch))
	for i, it := range batch {
		records[i] = map[string]any{
			"timeUnixNano": strconv.FormatInt(it.ts, 10) + "000000",
			"body":         map[string]string{"stringValue": it.body},
			"attributes":   attrs(map[string]string{"fidiba.record_type": it.typ}),
		}
	}
	out, _ := json.Marshal(map[string]any{
		"resourceLogs": []any{map[string]any{
			"resource":  map[string]any{"attributes": attrs(e.resource)},
			"scopeLogs": []any{map[string]any{"scope": map[string]any{"name": "fidiba", "version": SDKVersion, "attributes": attrs(map[string]string{"fidiba.batch_id": id})}, "logRecords": records}},
		}},
	})
	return out
}
