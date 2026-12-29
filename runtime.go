package fidiba

// SDK state and the per-exchange pipeline: fingerprint -> decide -> redact -> export. Processing runs on a background
// worker after the response is sent; replay mode processes synchronously so the observation is on disk at once.

import (
	"bufio"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	inflightBudget = 64 << 20 // body bytes buffered across in-flight requests
	maxPending     = 5000
	// What requests that wait to be processed may hold, addresses and headers included. Past it, requests are dropped.
	maxPendingBytes = inflightBudget + 16<<20
	// Requests, and bytes of all they hold, that wait for the tenant key: what a short job or a start makes.
	maxHeld        = 200
	maxHeldBytes   = 8 << 20
	maxConfigBytes = 4 << 20 // largest settings answer read
	pullEvery      = 60 * time.Second
)

// decision is what the filter made of a finished request that is to be sent, and what it was worked out from.
type decision struct {
	x                 *captured
	fp, reason, reqCT string
	durationMS        float64
}

// pull is how a request for settings ended: "down" is worth another try soon, "refused" is not.
type pull struct {
	got  string        // settings, refused or down
	wait time.Duration // how long ingest asked to wait
}

// keyState is the pseudonym key in use with its redactor. It is replaced as a whole, so an exchange is built and
// labelled with one consistent key and the export decision matches the key that redacted it.
type keyState struct {
	key        []byte
	redactor   *Redactor
	version    string
	exportable bool
}

type sdkState struct {
	cfg          *config
	keys         atomic.Pointer[keyState]
	procMu       sync.Mutex // held while an exchange is processed, so Flush waits for the one in progress
	filter       *filter
	exporter     *exporter
	replay       map[string]*recordedExchange
	setupAnswers map[string]json.RawMessage // connection setup statements (session.go)
	versions     sync.Map                   // by target: what each database server said it is (session.go)
	outMu        sync.Mutex
	outTold      atomic.Bool // that writing to FIDIBA_OUT failed
	envTold      atomic.Bool // that the key is for another environment
	pending      chan *exchange
	queued       atomic.Int64 // exchanges sent to pending and not yet processed (Flush waits for them)
	held         []*exchange  // finished requests to send, which wait for the tenant key (procMu)
	configured   atomic.Bool  // ingest has answered with settings
	askAfter     time.Time    // until then, Flush does not ask for settings: ingest said so, or will not give any (procMu)
	inflight     atomic.Int64
	waitingBytes atomic.Int64 // of that, what the exchanges in pending hold
	// recordMode: the key's environment is not production, so the mode it decides is record (config.modeFromKey).
	recordMode atomic.Bool
	enabled    atomic.Bool
	// Capture settings from remote config; they only narrow the local ones in cfg (algorithms.md 8.6).
	remoteSample atomic.Value // float64
	remoteRoutes atomic.Value // [][2]any
	remoteBodies atomic.Bool
	stopWorkers  chan struct{}
	workers      sync.WaitGroup
	bgCtx        context.Context // ends with the workers
	cancel       context.CancelFunc
	stats        struct{ seen, sent, counted, dropped atomic.Int64 }
	countsMu     sync.Mutex // one counts window at a time
	seenSent     int64      // stats.seen as of the last window (countsMu)
	pullMu       sync.Mutex // one request for settings at a time
	pulls        atomic.Int64
	lastPull     pull   // pullMu
	configETag   string // pullMu
	startedAt    time.Time
	jobServer    *http.Server // replay mode with FIDIBA_JOB_PORT
	cov          *covState    // replay mode with FIDIBA_COVERAGE_DIR: coverage lines (coverage.go)
}

// mode is the mode in use. It can only change between production and record, once the key's environment is known.
func (s *sdkState) mode() Mode {
	if s.recordMode.Load() {
		return ModeRecord
	}
	return s.cfg.mode
}

var (
	stateMu sync.Mutex
	state   atomic.Pointer[sdkState]
)

func getState() *sdkState { return state.Load() }

// SDK is the handle returned by Init.
type SDK struct{ s *sdkState }

// ExportReady reports whether the SDK can export: it is on and holds a tenant pseudonym key (from ingest, or an
// exportable FIDIBA_PSEUDONYM_KEY). Until then nothing is sent: up to 200 requests that finish before the first settings
// arrive wait for the key, and the others are counted as no_tenant_key gaps.
func (h *SDK) ExportReady() bool {
	if h == nil || h.s == nil || getState() != h.s {
		return false
	}
	return h.s.enabled.Load() && h.s.keys.Load().exportable
}

// ReportExportFailed records n exchanges that were lost after the SDK handed them to its exporter target (for
// example a relay that ran out of buffer space). They are reported to ingest as a gap with reason export_failed
// (spec/gap.schema.json), like the SDK's own losses.
func (h *SDK) ReportExportFailed(n int64) {
	if h == nil || h.s == nil || n <= 0 {
		return
	}
	h.s.exporter.noteDrop("export_failed", n)
}

// Mode reports the resolved mode.
func (h *SDK) Mode() Mode {
	if h == nil || h.s == nil {
		return ModeOff
	}
	return h.s.mode()
}

// Init starts the SDK. Call it once at startup, before serving traffic. With no key and no mode it is off.
func Init(o Options) (*SDK, error) {
	stateMu.Lock()
	defer stateMu.Unlock()
	if s := getState(); s != nil {
		return &SDK{s}, nil
	}
	cfg, err := resolveConfig(o, os.LookupEnv)
	if err != nil {
		return nil, err
	}
	if cfg.notSending != "" {
		say("%s", cfg.notSending)
	}
	if cfg.mode == ModeOff {
		return &SDK{}, nil
	}
	s, err := newState(cfg)
	if err != nil {
		return nil, err
	}
	state.Store(s)
	if len(s.exporter.targets) > 0 && !s.keys.Load().exportable && !cfg.remoteConfig && cfg.mode != ModeReplay {
		say(countsOnly)
	}
	if cfg.mode == ModeReplay && cfg.jobPort != "" {
		s.listenForJobs(cfg.jobPort)
	}
	return &SDK{s}, nil
}

const countsOnly = "only counts of requests are sent, because there is no key to make pseudonyms with. Fidiba's settings bring one, with " +
	"FIDIBA_KEY set and remote config on; else set FIDIBA_PSEUDONYM_KEY to 32 random bytes or more in base64."

func newState(cfg *config) (*sdkState, error) {
	key, version, exportable := localKey(cfg.pseudonymKey)
	var targets []Exporter
	if cfg.sendToFidiba {
		targets = append(targets, Exporter{URL: cfg.endpoint, Headers: map[string]string{"authorization": "Bearer " + cfg.key}})
	}
	targets = append(targets, cfg.exporters...)
	resource := map[string]string{"service.name": cfg.service, "fidiba.sdk.lang": "go", "fidiba.sdk.version": SDKVersion}
	if cfg.env != "" {
		resource["deployment.environment"] = cfg.env
	}
	s := &sdkState{
		cfg:         cfg,
		startedAt:   time.Now(),
		filter:      newFilter(cfg.repeatSample, time.Now().UnixMilli()),
		exporter:    newExporter(targets, resource, cfg.queueBytes, cfg.debug),
		pending:     make(chan *exchange, maxPending),
		stopWorkers: make(chan struct{}),
	}
	s.bgCtx, s.cancel = context.WithCancel(context.Background())
	s.keys.Store(&keyState{key: key, redactor: NewRedactor(key, cfg.policy, cfg.mode != ModeReplay), version: version, exportable: exportable})
	s.enabled.Store(cfg.enabled)
	s.remoteSample.Store(1.0)
	s.remoteRoutes.Store([][2]any(nil))
	s.remoteBodies.Store(true)
	if cfg.mode == ModeReplay {
		if cfg.replayFile == "" {
			return nil, errors.New("fidiba: replay mode needs FIDIBA_REPLAY_FILE")
		}
		m, err := loadReplay(cfg.replayFile)
		if err != nil {
			return nil, err
		}
		s.replay, s.setupAnswers = m, recordedAnswers(m)
		s.recordedVersions(m)
		for _, ex := range m {
			// Keys were masked with names on (2.5), so they are again here, whatever this process's own policy says.
			if slices.Contains(strings.Split(ex.PolicyVersion, "+"), "names") {
				s.red().namesRecorded = true // before the masker is made
				break
			}
		}
		if cfg.coverageDir != "" {
			s.cov = startCoverage(cfg.coverageDir, cfg.coverageRoot)
		}
		return s, nil
	}
	if cfg.outDir != "" {
		if err := os.MkdirAll(cfg.outDir, 0o755); err != nil {
			say("FIDIBA_OUT %s is not writable (%v); no local corpus is written", cfg.outDir, err)
			cfg.outDir = ""
		}
	}
	s.workers.Add(2)
	go s.worker()
	go s.ticker()
	if cfg.remoteConfig {
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			s.keepConfig()
		}()
	}
	s.exporter.start(time.Second)
	return s, nil
}

// Flush processes finished exchanges and sends everything queued. It returns when ctx is done; give it a deadline
// (for example 2 s) so a slow ingest never holds up the caller.
func (h *SDK) Flush(ctx context.Context) {
	if h == nil || h.s == nil {
		return
	}
	h.s.flush(ctx, false)
}

// flush is Flush; last says that the process ends, so there is no later one. What waits for the settings then asks for
// them even if ingest said to wait, and twice, as an export is sent.
func (s *sdkState) flush(ctx context.Context, last bool) {
	s.drainCtx(ctx)
	// Read before asking whether they wait: a request for settings that ends in between is this flush's too.
	ended := s.pulls.Load()
	if s.waitsForKey(last) {
		// They wait for the first settings: a quarter of the time is left for sending.
		wait, cancel := ctx, context.CancelFunc(func() {})
		if d, ok := ctx.Deadline(); ok {
			wait, cancel = context.WithDeadline(ctx, d.Add(-time.Until(d)/4))
		}
		pulled := make(chan struct{})
		go func() {
			defer close(pulled)
			if r := s.pullConfigSince(ended); r.got != "down" || r.wait > 0 || !last {
				return
			}
			select {
			case <-wait.Done():
			case <-time.After(againAfter):
				if s.waitsForKey(last) {
					s.pullConfig()
				}
			}
		}()
		select {
		case <-pulled:
		case <-wait.Done():
		}
		cancel()
		if last && s.waitsForKey(last) {
			s.endsTooSoon("settings", s.cfg.endpoint)
			s.dropHeld()
		}
	}
	s.flushCounts()
	if sent := s.exporter.flush(ctx, true, last); last && (!sent || s.queued.Load() > 0) && len(s.exporter.targets) > 0 {
		s.endsTooSoon("export", s.exporter.targets[0].URL)
	}
}

// endsTooSoon: the last flush has run out of time. Said unless the log has it already that ingest cannot be reached.
func (s *sdkState) endsTooSoon(channel, url string) {
	s.exporter.trouble.begins(channel, "unreachable", fmt.Sprintf("no answer from %s before the SDK stopped; what was recorded last may be lost. The app is not affected", originOf(url)))
}

// Shutdown flushes and stops the SDK, returning by ctx's deadline at the latest. Safe to call more than once.
func (h *SDK) Shutdown(ctx context.Context) error {
	if h == nil || h.s == nil {
		return nil
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	if getState() != h.s {
		return nil
	}
	state.Store(nil) // new requests are no longer captured
	if h.s.jobServer != nil {
		_ = h.s.jobServer.Close()
	}
	h.s.cov.close() // the last idle line (Go has no exit hook: Shutdown is the clean exit)
	h.s.flush(ctx, true)
	select {
	case <-h.s.stopWorkers:
	default:
		close(h.s.stopWorkers)
	}
	h.s.cancel()
	stopped := make(chan struct{})
	go func() {
		h.s.workers.Wait()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-ctx.Done():
	}
	h.s.exporter.close(ctx)
	return ctx.Err()
}

func (s *sdkState) worker() {
	defer s.workers.Done()
	for {
		select {
		case x := <-s.pending:
			s.procMu.Lock()
			s.processQueued(x)
			s.procMu.Unlock()
		case <-s.stopWorkers:
			s.drain()
			return
		}
	}
}

// processQueued processes an exchange taken off s.pending; the caller holds procMu.
func (s *sdkState) processQueued(x *exchange) {
	defer s.queued.Add(-1)
	s.waitingBytes.Add(-x.queuedWith)
	s.processOne(x)
}

// drain processes everything pending; the worker calls it when it stops.
func (s *sdkState) drain() { s.drainCtx(context.Background()) }

// drainCtx processes the pending exchanges until none are left or ctx is done; the rest stay for the worker.
func (s *sdkState) drainCtx(ctx context.Context) {
	handoff := time.Now().Add(100 * time.Millisecond)
	for ctx.Err() == nil {
		s.procMu.Lock()
		select {
		case x := <-s.pending:
			s.processQueued(x)
			s.procMu.Unlock()
			continue
		default:
		}
		s.procMu.Unlock()
		if s.queued.Load() <= 0 || time.Now().After(handoff) {
			return
		}
		// The worker took an exchange off the channel but has not locked procMu yet: wait for it, briefly,
		// so a Flush under steady traffic does not spend its whole deadline here.
		time.Sleep(time.Millisecond)
	}
}

func (s *sdkState) ticker() {
	defer s.workers.Done()
	counts := time.NewTicker(60 * time.Second)
	defer counts.Stop()
	for {
		select {
		case <-s.stopWorkers:
			return
		case <-counts.C:
			s.flushCounts()
		}
	}
}

// keepConfig pulls settings now and every minute, until the workers stop. Until the first ones arrive, a failed request
// is tried again after about 1, 2, 4 seconds and so on, since nothing can be sent before.
func (s *sdkState) keepConfig() {
	for failures := 0; ; {
		if early := s.mayNotAskFor(); early > 0 { // a Flush asked meanwhile, and was told to wait
			select {
			case <-s.stopWorkers:
				return
			case <-time.After(early):
			}
			continue
		}
		r := s.pullConfig()
		delay := pullEvery
		if r.got == "down" && !s.configured.Load() {
			delay = againIn(failures)
			failures++
		}
		select {
		case <-s.stopWorkers:
			return
		case <-time.After(max(delay, r.wait)):
		}
	}
}

// againIn is how long after a failed request for the first settings the next one is made, by how many failed before it.
// It is spread out, so that the processes of a fleet do not all come back at once.
func againIn(failures int) time.Duration {
	return time.Duration(float64(min(pullEvery, time.Second<<min(failures, 6))) * (0.75 + rand.Float64()/2))
}

func (s *sdkState) red() *Redactor { return s.keys.Load().redactor }

// watched reports whether a request path is captured at all. Local and remote rules each give a rate (route
// rules, then sample); the lower wins, so remote config can only narrow capture.
func (s *sdkState) watched(path string) bool {
	if s.cfg.mode == ModeReplay {
		return true
	}
	rate := min(s.localRate(path), s.remoteRate(path))
	return rate >= 1 || (rate > 0 && rand.Float64() < rate)
}

func (s *sdkState) localRate(path string) float64 {
	return routeRate(s.cfg.routes, s.cfg.sample, path)
}

func (s *sdkState) remoteRate(path string) float64 {
	return routeRate(s.remoteRoutes.Load().([][2]any), s.remoteSample.Load().(float64), path)
}

func routeRate(routes [][2]any, sample float64, path string) float64 {
	for _, r := range routes {
		if globMatch(r[0].(string), path) {
			return r[1].(float64)
		}
	}
	return sample
}

func (s *sdkState) startExchange(traceID, replayID string) *exchange {
	x := &exchange{wantBodies: s.cfg.bodies && s.remoteBodies.Load(), early: !s.configured.Load()}
	x.bodies = x.wantBodies
	x.id, x.traceID, x.startedAt = newID(), traceID, time.Now()
	if x.traceID == "" {
		x.traceID = x.id
	}
	if s.cfg.mode == ModeReplay {
		x.replay = newReplayCursor(s.replay[replayID], replayID, s.red().masker())
		if replayID != "" {
			x.id = replayID
		}
	}
	return x
}

// reserve counts body bytes (or rows) kept for x against the in-flight budget; false when it is spent, and they must
// not be kept. x.mu is held.
func (s *sdkState) reserve(x *exchange, n int) bool {
	// A call can finish after its exchange was processed: a reservation made then would never be given back.
	if x.released || x.waiting {
		return false
	}
	if s.inflight.Add(int64(n)) > inflightBudget {
		s.inflight.Add(-int64(n))
		x.truncated = true
		return false
	}
	x.budgeted += n
	return true
}

// charge is the same for what must be kept. It leaves less room for the rest. x.mu is held.
func (s *sdkState) charge(x *exchange, n int) {
	if !x.released && !x.waiting {
		s.inflight.Add(int64(n))
		x.budgeted += n
	}
}

// chargeFor is charge for what x holds of a call: its request's body (the call's key is made from it), the address and
// headers, a logged message.
func (s *sdkState) chargeFor(x *exchange, e *rawEffect, n int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if e.seq < maxEffects { // the rest are not kept
		s.charge(x, n)
	}
}

// finish is called once the response has been sent. It never blocks the request.
func (s *sdkState) finish(x *exchange) {
	x.mu.Lock()
	if x.finished {
		x.mu.Unlock()
		return
	}
	x.finished, x.endedAt = true, time.Now() // the queue is not the app's time
	x.clientGone = nil
	s.charge(x, len(x.url)+sizeOfHeader(x.reqHeader)+sizeOfHeader(x.resHeader))
	held := int64(x.budgeted)
	x.queuedWith = held
	x.mu.Unlock()
	if s.cfg.mode == ModeReplay {
		s.processOne(x)
		return
	}
	s.queued.Add(1)
	if n := s.waitingBytes.Add(held); n <= maxPendingBytes || n == held { // with nothing else waiting there is always room for one
		select {
		case s.pending <- x:
			return
		default:
		}
	}
	s.queued.Add(-1)
	s.waitingBytes.Add(-held)
	s.exporter.noteDrop("processing_backlog", 1)
	s.stats.dropped.Add(1)
	s.release(x)
}

func (s *sdkState) release(x *exchange) {
	x.mu.Lock()
	defer x.mu.Unlock()
	s.inflight.Add(-int64(x.budgeted))
	x.budgeted, x.released = 0, true
	x.reqBody, x.resBody, x.effects, x.decision = nil, nil, nil, nil
}

func (s *sdkState) processOne(x *exchange) {
	held := false
	defer func() {
		if !held {
			s.release(x)
		}
	}()
	// Capture was turned off while the request ran, or waited: nothing of it is sent.
	if s.cfg.mode != ModeReplay && !s.enabled.Load() {
		if d := x.decision; d != nil {
			s.filter.forget(d.fp, d.reason)
		}
		return
	}
	defer func() {
		if r := recover(); r != nil {
			if s.cfg.mode == ModeReplay {
				s.exporter.noteDrop("replay_output_failed", 1)
			} else {
				s.exporter.noteDrop("redaction_failed", 1)
			}
			s.stats.dropped.Add(1)
			if s.cfg.mode == ModeReplay || s.cfg.debug {
				say("dropped exchange %s: %s", x.id, typeAndPlace(r))
			}
		}
	}()
	if err := s.process(x); err == errHeld {
		held = true
	} else if err != nil {
		panic(err)
	}
}

// decide says whether a finished request is sent, and as what: once, and counted then. Nil: it is only counted.
func (s *sdkState) decide(live *exchange) *decision {
	s.stats.seen.Add(1)
	x := live.snapshot()
	durationMS := float64(x.endedAt.Sub(x.startedAt).Microseconds()) / 1000
	reqPath, _, _ := strings.Cut(x.url, "?")
	if x.route == "" {
		// Fallback route: the path template with any segment a detector flags replaced (algorithms.md 3).
		x.route = s.red().RouteTemplate(reqPath)
	}
	route := x.route
	if x.status >= 500 && (x.failure == nil || x.failure.kind == "swallowed") {
		msg := fmt.Sprintf("HTTP %d", x.status)
		var frames []string
		if x.failure != nil {
			msg += ": " + x.failure.message
			frames = x.failure.frames
		}
		x.failure = &failure{"status_5xx", msg, frames}
	}
	if x.failure == nil && s.cfg.slowMS > 0 && durationMS > s.cfg.slowMS {
		x.failure = &failure{"rule", fmt.Sprintf("slow request: %.0f ms > %g ms", durationMS, s.cfg.slowMS), nil}
	}
	if x.failure == nil && x.status >= 400 && x.status < 500 {
		for _, g := range s.cfg.fail4xxRoutes {
			if globMatch(g, cmp.Or(live.path, reqPath)) {
				x.failure = &failure{"rule", fmt.Sprintf("HTTP %d on a watched route", x.status), nil}
				break
			}
		}
	}
	effects := make([]fpEffect, len(x.effects))
	for i, e := range x.effects {
		if q, ok := e.request.(SQLRequest); ok && e.shapeKey == "" {
			e.shapeKey = SQLKey(q.SQL) // not on the request's time
		}
		effects[i] = fpEffect{e.kind, e.shapeKey}
	}
	reqCT := first(x.reqHeader, "content-type")
	fk, frames := "", []string(nil)
	if x.failure != nil {
		fk, frames = x.failure.kind, x.failure.frames
	}
	fp := fingerprint(x.method, route, x.url, x.reqBody, reqCT, x.status, effects, fk, frames)

	reason := ""
	if s.cfg.mode != ModeReplay {
		reason = s.filter.decide(fp, decideMeta{route, x.method, statusClass(x.status), x.failure != nil, durationMS}, time.Now().UnixMilli())
		// Back-pressure: samples become counts first, then new shapes; failures are kept.
		if reason != "" && reason != "failure" && s.exporter.pressured() {
			if reason != "new_shape" || s.exporter.nearlyFull() {
				s.filter.forget(fp, reason) // still unsent: a later request may send it
				reason = ""
			}
		}
		if reason == "" && s.cfg.mode == ModeRecord && s.cfg.outDir != "" && (!s.keys.Load().exportable || !s.exporter.connected()) {
			reason = "record" // the only copy: a request left out here is never replayed (algorithms.md 6)
		}
		if reason == "" {
			s.stats.counted.Add(1)
			return nil
		}
	}
	return &decision{x, fp, reason, reqCT, durationMS}
}

// errHeld is process's when the request now waits for the tenant key.
var errHeld = errors.New("fidiba: held")

func (s *sdkState) process(live *exchange) error {
	d := live.decision
	if d == nil {
		if d = s.decide(live); d == nil {
			return nil
		}
	}
	x := d.x
	// One key snapshot for building, labelling and the export decision.
	ks := s.keys.Load()
	// Read after the key: the settings that brought it can say that nothing is sent.
	if s.cfg.mode != ModeReplay && !s.enabled.Load() {
		s.filter.forget(d.fp, d.reason)
		return nil
	}
	local := s.cfg.mode == ModeReplay || s.cfg.outDir != ""
	if !local && !ks.exportable {
		if s.hold(live, d) {
			return errHeld
		}
		s.dropUnkeyed(d)
		return nil
	}
	if live.early && s.cfg.mode != ModeReplay {
		// The first settings can narrow capture, and hold for what was captured before them too.
		if live.path != "" {
			if ours, theirs := s.localRate(live.path), s.remoteRate(live.path); theirs < ours && rand.Float64() >= theirs/ours {
				s.filter.forget(d.fp, d.reason)
				return nil
			}
		}
		if live.wantBodies && !s.remoteBodies.Load() {
			s.dropUnkeyed(d)
			return nil
		}
	}
	ex := s.build(ks, live, x, d.fp, d.reason, d.durationMS, x.route, d.reqCT)
	s.stats.sent.Add(1)
	if s.cfg.mode == ModeReplay {
		if x.replay != nil {
			live.mu.Lock()
			u := append([]wireUnmatched{}, x.replay.unmatched...)
			live.mu.Unlock()
			ex.Unmatched = &u
		}
		return s.writeReplayOutput(ex)
	}
	if s.cfg.outDir != "" {
		if err := s.appendLocal(ex); err != nil && !s.outTold.Swap(true) {
			say("FIDIBA_OUT write failed: %v", err)
		}
	}
	if ks.exportable {
		s.exporter.enqueue("exchange", ex, false)
	}
	return nil
}

// hold keeps a request to send until the first settings bring the tenant key, which masking needs: else the first
// requests after a start, and everything a short job does, would never be recorded. It stays as it was captured, in this
// process's memory only, and is masked and sent once the key is there (releaseHeld). procMu is held.
func (s *sdkState) hold(live *exchange, d *decision) bool {
	if !s.cfg.remoteConfig || s.configured.Load() || len(s.held) >= maxHeld {
		return false
	}
	more := live.unweighed()
	live.mu.Lock()
	s.charge(live, more)
	live.mu.Unlock()
	n := live.reserved()
	for _, h := range s.held {
		n += h.reserved()
	}
	if n > maxHeldBytes {
		return false
	}
	// As it is now: a call that ends while it waits is not its request's any more, nor is what the app still reads.
	live.mu.Lock()
	live.waiting = true
	for i, e := range d.x.effects {
		now := *e
		d.x.effects[i] = &now
	}
	live.mu.Unlock()
	for _, e := range d.x.effects {
		e.request, e.response = frozen(e.request), frozen(e.response)
	}
	live.decision = d
	s.held = append(s.held, live)
	return true
}

// dropUnkeyed: without a tenant key nothing leaves the process. The shape counts as unsent, so a later request can be
// sent for it.
func (s *sdkState) dropUnkeyed(d *decision) {
	s.filter.forget(d.fp, d.reason)
	s.exporter.noteDrop("no_tenant_key", 1)
	s.stats.dropped.Add(1)
}

// releaseHeld: ingest has answered, so what waited for the key is sent with it, or dropped when there is none.
func (s *sdkState) releaseHeld(configured bool) {
	s.procMu.Lock() // nothing is being decided meanwhile, so nothing starts to wait after this
	if configured {
		s.configured.Store(true)
	}
	n := len(s.held)
	s.procMu.Unlock()
	for range n { // one at a time: a last flush that runs out of time takes the rest
		if !s.releaseOne() {
			return
		}
	}
}

func (s *sdkState) releaseOne() bool {
	s.procMu.Lock()
	defer s.procMu.Unlock()
	if len(s.held) == 0 {
		return false
	}
	x := s.held[0]
	s.held = slices.Delete(s.held, 0, 1)
	if s.keys.Load().exportable {
		s.processOne(x)
	} else {
		s.dropUnkeyed(x.decision)
		s.release(x)
	}
	return true
}

// dropHeld: no key comes in time for what waits.
func (s *sdkState) dropHeld() {
	s.procMu.Lock()
	defer s.procMu.Unlock()
	for _, x := range s.held {
		s.dropUnkeyed(x.decision)
		s.release(x)
	}
	s.held = nil
}

// waitsForKey says whether requests wait for the settings, which can be asked for now (or for the last time).
func (s *sdkState) waitsForKey(last bool) bool {
	s.procMu.Lock()
	defer s.procMu.Unlock()
	return len(s.held) > 0 && (last || !time.Now().Before(s.askAfter))
}

func (s *sdkState) doNotAskFor(d time.Duration) {
	s.procMu.Lock()
	defer s.procMu.Unlock()
	s.askAfter = time.Now().Add(d)
}

func (s *sdkState) mayNotAskFor() time.Duration {
	s.procMu.Lock()
	defer s.procMu.Unlock()
	return time.Until(s.askAfter)
}

func first(h map[string][]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// headerValues are all the values of a header.
func headerValues(h map[string][]string, name string) []string {
	var out []string
	for k, v := range h {
		if strings.EqualFold(k, name) {
			out = append(out, v...)
		}
	}
	return out
}

func round3(f float64) float64 { return float64(int64(f*1000+0.5)) / 1000 }

// build redacts x, a snapshot of live, into its wire form. The app may still be reading a response of live's, so live.mu
// is not held.
func (s *sdkState) build(ks *keyState, live *exchange, x *captured, fp, reason string, durationMS float64, route, reqCT string) *wireExchange {
	r := ks.redactor
	ex := &wireExchange{
		SchemaVersion: 1, AlgorithmsVersion: AlgorithmsVersion, ExchangeID: x.id, TraceID: x.traceID, Service: s.cfg.service, Env: s.cfg.env,
		CommitSHA: s.cfg.commitSHA, RedactionPolicyVersion: r.PolicyVersion, PseudonymKeyVersion: ks.version, Fingerprint: fp,
		SendReason: reason, StartedAt: x.startedAt.UTC().Format("2006-01-02T15:04:05.000Z"), DurationMS: round3(durationMS),
		Effects: []wireEffect{},
	}
	if x.replay != nil {
		ex.SessionID = x.replay.sessionID
	} else {
		ex.SessionID = r.SessionID(headerValues(x.reqHeader, "cookie"), headerValues(x.resHeader, "set-cookie"))
	}
	reqCut, resCut := x.requestCut(), x.resCut || x.resBytes > len(x.resBody)
	redactRequest := func(r *Redactor) {
		ex.Request = wireHTTP{Method: x.method, URL: r.RedactURL(x.url), Route: x.route, Headers: r.RedactHeaders(x.reqHeader)}
		if len(x.reqBody) > 0 {
			b, dropped := r.RedactEncodedBody(x.reqBody, reqCT, first(x.reqHeader, "content-encoding"), reqCut)
			if dropped != "" {
				ex.Request.BodyDropped = dropped
			} else if len(b) > 0 {
				ex.Request.Body = base64.StdEncoding.EncodeToString(b)
			}
		}
		ex.Request.BodyTruncated = reqCut && ex.Request.BodyDropped == ""
	}
	// Read once for the secrets it carries (8.9), and again only when it has some, since they can stand in it twice.
	if carrying := r.carrying(redactRequest); carrying != r {
		r = carrying
		redactRequest(r)
	}
	ex.Response = wireHTTP{Status: x.status, Headers: r.RedactHeaders(x.resHeader)}
	if x.sniffedType != "" {
		ex.Response.Headers["content-type"] = append(ex.Response.Headers["content-type"], x.sniffedType)
	}
	if len(x.resBody) > 0 {
		b, dropped := r.RedactEncodedBody(x.resBody, first(x.resHeader, "content-type"), first(x.resHeader, "content-encoding"), resCut)
		if dropped != "" {
			ex.Response.BodyDropped = dropped
		} else if len(b) > 0 {
			ex.Response.Body = base64.StdEncoding.EncodeToString(b)
		}
	}
	ex.Response.BodyTruncated = resCut && ex.Response.BodyDropped == ""
	replaying := s.cfg.mode == ModeReplay
	versioned := map[string]bool{}
	for _, le := range x.effects {
		live.mu.Lock()
		e := *le
		live.mu.Unlock()
		c := codecFor(e.kind)
		pc := payloadCodec(e.kind, e.custom, e.request)
		out := wireEffect{Seq: e.seq, Kind: e.kind, Target: e.target}
		if e.custom && e.target != "" {
			out.Target = r.customTarget(e.target)
		}
		var wireReq any
		if e.request != nil {
			func() {
				defer func() {
					if recover() != nil {
						wireReq, out.Dropped = nil, "request:redaction_failed"
					}
				}()
				raw := called(e.request)
				if why, ok := raw.(notKept); ok {
					out.Dropped = "request:" + string(why)
					return
				}
				wireReq = pc.redactRequest(r, raw)
			}()
		}
		out.Request = wireReq
		if replaying && e.key != "" {
			out.Key = e.key
		} else {
			stored := e.key
			if stored != "" {
				stored = r.ScanString(stored)
			}
			out.Key = c.wireKeyOf(wireReq, stored, r.masker())
		}
		if e.hasDur {
			d := round3(e.durationMS)
			out.DurationMS = &d
		}
		if e.err != "" {
			out.Error, out.ErrorName = r.ScanString(e.err), e.errName
		}
		if !replaying && e.kind != "log_error" && !e.hasDur && e.response == nil && e.err == "" {
			end := "response:unfinished" // a replay must not take it for an empty answer
			if x.clientLeft {
				end = "response:client_left"
			}
			out.Dropped = joinErr(out.Dropped, end)
		}
		if e.response != nil {
			if e.responseIn {
				out.Response = e.response
			} else {
				func() {
					defer func() {
						if recover() != nil {
							out.Response, out.Dropped = nil, joinErr(out.Dropped, "response:redaction_failed")
						}
					}()
					raw := called(e.response)
					if why, ok := raw.(notKept); ok {
						out.Dropped = joinErr(out.Dropped, "response:"+string(why))
						return
					}
					resp, err := pc.redactResponse(r, raw, e.request)
					if err != nil {
						out.Dropped = joinErr(out.Dropped, "response:"+err.Error())
						return
					}
					if o, ok := resp.(*Object); ok && e.kind == "sql" && !e.custom && !versioned[e.target] {
						if v := s.serverVersion(e.target); v != "" {
							o.Set("server_version", v)
							versioned[e.target] = true // once is enough for each server
						}
					}
					out.Response = resp
				}()
			}
		}
		ex.Effects = append(ex.Effects, out)
	}
	if x.failure != nil {
		f := &wireFailure{Kind: x.failure.kind, Frames: x.failure.frames}
		if x.failure.message != "" {
			f.Message = r.ScanString(x.failure.message)
		}
		ex.Failure = f
	}
	live.mu.Lock()
	ex.Truncated = live.truncated // last: a response read above can have been cut since the snapshot
	live.mu.Unlock()
	return ex
}

// called is a payload, made now when it was left as a func.
func called(payload any) any {
	if f, ok := payload.(func() any); ok {
		return f()
	}
	return payload
}

// frozen is payload as it is now, when it was left as a func.
func frozen(payload any) any {
	f, ok := payload.(func() any)
	if !ok {
		return payload
	}
	var now any
	var failed any
	func() {
		defer func() { failed = recover() }()
		now = f()
	}()
	return func() any {
		if failed != nil {
			panic(failed)
		}
		return now
	}
}

// notKept is what a lazy response returns when the SDK could not keep it: the reason (algorithms.md section 8).
type notKept string

func joinErr(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

var unsafeID = regexp.MustCompile(`[^A-Za-z0-9._-]`)

func (s *sdkState) writeReplayOutput(ex *wireExchange) error {
	out := s.cfg.replayOutput
	if out == "" {
		return nil
	}
	data, err := json.Marshal(ex)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	isDir := strings.HasSuffix(out, "/")
	if !isDir {
		if st, err := os.Stat(out); err == nil && st.IsDir() {
			isDir = true
		}
	}
	if isDir {
		if err := os.MkdirAll(out, 0o755); err != nil {
			return err
		}
		id := unsafeID.ReplaceAllString(ex.ExchangeID, "_")
		if id == "" {
			id = "unknown-" + ex.TraceID
		}
		// Write then rename, so a reader polling the directory never sees a half-written file.
		target := filepath.Join(out, id+".json")
		tmp := fmt.Sprintf("%s.%d.%s.tmp", target, os.Getpid(), newID()[:8])
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			return err
		}
		return os.Rename(tmp, target)
	}
	s.outMu.Lock()
	defer s.outMu.Unlock()
	f, err := os.OpenFile(out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}

func (s *sdkState) appendLocal(ex *wireExchange) error {
	data, err := json.Marshal(ex)
	if err != nil {
		return err
	}
	service := strings.Map(func(r rune) rune {
		if strings.ContainsRune("\\/:*?\"<>|\x00", r) {
			return '_' // file names cannot hold it, on every system
		}
		return r
	}, s.cfg.service)
	name := filepath.Join(s.cfg.outDir, service+"-"+ex.StartedAt[:10]+".jsonl")
	s.outMu.Lock()
	defer s.outMu.Unlock()
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(data, '\n'))
	return err
}

// loadReplay loads a JSONL file, or every *.jsonl file in a directory.
func loadReplay(p string) (map[string]*recordedExchange, error) {
	files := []string{p}
	if st, err := os.Stat(p); err != nil {
		return nil, fmt.Errorf("fidiba: replay file: %w", err)
	} else if st.IsDir() {
		matches, _ := filepath.Glob(filepath.Join(p, "*.jsonl"))
		sort.Strings(matches)
		files = matches
	}
	m := map[string]*recordedExchange{}
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
		line := 0
		for sc.Scan() {
			line++
			b := strings.TrimSpace(sc.Text())
			if b == "" {
				continue
			}
			var ex recordedExchange
			if err := json.Unmarshal([]byte(b), &ex); err != nil {
				fh.Close()
				return nil, fmt.Errorf("fidiba: %s:%d: invalid JSON in replay file: %w", f, line, err)
			}
			m[ex.ExchangeID] = &ex
		}
		fh.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// Remote config (spec/sdk-config.schema.json).

type remoteConfig struct {
	Env               string // the environment the source token belongs to
	PseudonymKey      string
	KeyVersion        string
	PolicyVersion     string
	Capture           remoteCapture
	Redact            json.RawMessage // see remoteRedact
	KnownFingerprints []string
}

type remoteCapture struct {
	Enabled *bool
	Sample  *float64
	Routes  map[string]any
	Bodies  *bool
}

// UnmarshalJSON takes any JSON object. A setting of the wrong type is left out, and the others still count.
func (c *remoteConfig) UnmarshalJSON(data []byte) error {
	var all, capture map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	if all == nil {
		return errors.New("fidiba: null is no settings")
	}
	setting(all, "env", &c.Env)
	setting(all, "pseudonym_key", &c.PseudonymKey)
	setting(all, "key_version", &c.KeyVersion)
	setting(all, "policy_version", &c.PolicyVersion)
	setting(all, "capture", &capture)
	setting(capture, "enabled", &c.Capture.Enabled)
	setting(capture, "sample", &c.Capture.Sample)
	setting(capture, "routes", &c.Capture.Routes)
	setting(capture, "bodies", &c.Capture.Bodies)
	c.Redact = all["redact"]
	setting(all, "known_fingerprints", &c.KnownFingerprints)
	return nil
}

func setting[T any](from map[string]json.RawMessage, name string, to *T) {
	var v T
	if json.Unmarshal(from[name], &v) == nil {
		*to = v
	}
}

func isLocalhost(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := u.Hostname()
	return strings.EqualFold(h, "localhost") || h == "127.0.0.1" || h == "::1"
}

// pullConfig pulls the settings (wire-format.md, "Config pull"). It joins a request for them that is under way.
func (s *sdkState) pullConfig() pull {
	return s.pullConfigSince(s.pulls.Load())
}

// pullConfigSince also takes the answer of a request that ended after the caller read s.pulls as ended.
func (s *sdkState) pullConfigSince(ended int64) pull {
	s.pullMu.Lock()
	defer s.pullMu.Unlock()
	if s.pulls.Load() == ended {
		s.lastPull = s.askConfig()
		s.pulls.Add(1)
	}
	return s.lastPull
}

func (s *sdkState) askConfig() pull {
	// Ingest will not give settings until something is changed: nothing waits for them.
	refused := func() pull {
		s.doNotAskFor(pullEvery)
		s.releaseHeld(false)
		return pull{got: "refused"}
	}
	if s.cfg.key == "" {
		return refused()
	}
	if !strings.HasPrefix(s.cfg.endpoint, "https://") && !isLocalhost(s.cfg.endpoint) {
		if s.cfg.debug {
			say("settings are not asked for over plain http")
		}
		return refused()
	}
	trouble, where := &s.exporter.trouble, originOf(s.cfg.endpoint)
	failed := func(reason string) {
		if s.cfg.debug {
			say("the request for settings failed: %s", reason)
		}
	}
	settled := func() pull {
		if s.keys.Load().exportable {
			trouble.ends("settings")
		} else if s.bgCtx.Err() == nil {
			trouble.begins("settings", "key", where+" has no usable pseudonym key for this FIDIBA_KEY, so requests are not sent, only counts; asking again every minute")
		}
		return pull{got: "settings"}
	}
	res, body, err := s.getConfig()
	reason := ""
	if err != nil {
		reason = why(err)
	} else {
		reason = fmt.Sprintf("HTTP %d", res.StatusCode)
		switch {
		case res.StatusCode == http.StatusNotModified:
			if !s.configured.Load() {
				s.releaseHeld(false) // to a request that had nothing to compare with
			}
			return settled()
		case isRedirect(res.StatusCode):
			failed(reason)
			trouble.begins("settings", "redirect", redirectMessage(s.cfg.endpoint, res))
			return refused()
		case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
			failed(reason)
			trouble.begins("settings", "key", fmt.Sprintf("%s rejected FIDIBA_KEY (HTTP %d), which takes a source token; nothing is sent until it is fixed", where, res.StatusCode))
			return refused()
		case res.StatusCode != http.StatusOK:
		case len(body) > maxConfigBytes:
			reason = "the answer is larger than 4 MB"
		default:
			var c remoteConfig
			if json.Unmarshal(body, &c) == nil {
				s.applyRemoteConfig(&c)
				s.configETag = res.Header.Get("etag")
				s.releaseHeld(true)
				return settled()
			}
			reason = "the answer is not valid settings"
		}
	}
	if s.bgCtx.Err() != nil {
		return pull{got: "down"} // the SDK was shut down meanwhile
	}
	failed(reason)
	// Later on the last settings stay in use, and it is the exports that say whether anything is lost.
	if !s.keys.Load().exportable {
		trouble.begins("settings", "unreachable", fmt.Sprintf("cannot get settings from %s (%s); trying again. Nothing is sent without them. The app is not affected", where, reason))
	}
	down := pull{got: "down"}
	if res != nil {
		if down.wait = retryAfter(res.Header); down.wait > 0 {
			s.doNotAskFor(down.wait)
		}
	}
	return down
}

// getConfig is one request for the settings. The body is cut one byte past the most that is read.
func (s *sdkState) getConfig() (*http.Response, []byte, error) {
	ctx, cancel := context.WithTimeout(s.bgCtx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.endpoint+"/v1/sdk/config", nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("authorization", "Bearer "+s.cfg.key)
	req.Header.Set("x-fidiba-service", s.cfg.service)
	if s.cfg.env != "" {
		req.Header.Set("x-fidiba-env", s.cfg.env)
	}
	if s.configETag != "" {
		req.Header.Set("if-none-match", s.configETag)
	}
	res, err := s.exporter.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxConfigBytes+1))
	return res, body, err
}

func (s *sdkState) applyRemoteConfig(c *remoteConfig) {
	switch here := s.cfg.env; {
	case c.Env == "":
	case s.cfg.modeFromKey:
		s.recordMode.Store(c.Env != "production")
		if !s.cfg.repeatSampleSet {
			s.filter.setRepeatSample(defaultRepeatSample(s.mode()))
		}
	case here != "" && here != c.Env && s.cfg.sendToFidiba && !s.envTold.Swap(true):
		say("the environment here is %.64q, but the source token is for %.64q, so Fidiba refuses what is recorded: set FIDIBA_ENV to the token's, or use a source token for this one", here, c.Env)
	}
	next := *s.keys.Load()
	changed := false
	if key, err := base64.StdEncoding.DecodeString(c.PseudonymKey); err == nil && len(key) >= 32 {
		next.key, next.version, next.exportable, changed = key, cmp.Or(c.KeyVersion, "remote"), true, true
	}
	if changed || len(c.Redact) > 0 {
		// Remote config can add fields and patterns, applied with whichever key is in use; Keep stays
		// local-only (algorithms.md 8.6).
		p := Policy{Version: c.PolicyVersion, Keep: s.cfg.policy.Keep}
		fields, patterns, names := remoteRedact(c.Redact)
		p.Names = s.cfg.policy.Names || names
		p.Fields = append(append([]string(nil), s.cfg.policy.Fields...), fields...)
		p.Patterns = append(append([]string(nil), s.cfg.policy.Patterns...), patterns...)
		next.redactor = NewRedactor(next.key, p, s.cfg.mode != ModeReplay)
		changed = true
	}
	if c.Capture.Enabled != nil {
		s.enabled.Store(*c.Capture.Enabled && s.cfg.mode != ModeOff)
	}
	if c.Capture.Sample != nil && *c.Capture.Sample >= 0 && *c.Capture.Sample <= 1 {
		s.remoteSample.Store(*c.Capture.Sample)
	}
	if c.Capture.Routes != nil {
		routes := [][2]any{}
		for g, r := range c.Capture.Routes {
			if r, ok := r.(float64); ok && r >= 0 && r <= 1 {
				routes = append(routes, [2]any{g, r})
			}
		}
		sortRoutes(routes)
		s.remoteRoutes.Store(routes)
	}
	if c.Capture.Bodies != nil {
		s.remoteBodies.Store(*c.Capture.Bodies)
	}
	if c.KnownFingerprints != nil {
		s.filter.setKnown(c.KnownFingerprints)
	}
	if changed { // last: a key makes sending possible, and the rest says what may be sent
		s.keys.Store(&next)
	}
}

// remoteRedact is the redact block of remote config. Anything but lists of strings is invalid, and fails closed as an
// invalid pattern does (bodies dropped); the rest of the config still applies (wire-format.md).
func remoteRedact(raw json.RawMessage) (fields, patterns []string, names bool) {
	var r struct {
		Fields   []*string `json:"fields"`
		Patterns []*string `json:"patterns"`
		Names    any       `json:"names"`
	}
	invalid := []string{""} // the empty pattern is invalid
	if len(raw) > 0 && json.Unmarshal(raw, &r) != nil {
		return nil, invalid, r.Names == true // what did parse is filled in
	}
	names = r.Names == true
	for _, f := range r.Fields {
		if f == nil {
			return nil, invalid, names
		}
		fields = append(fields, *f)
	}
	for _, p := range r.Patterns {
		if p == nil {
			return nil, invalid, names
		}
		patterns = append(patterns, *p)
	}
	return fields, patterns, names
}

func (s *sdkState) flushCounts() {
	s.countsMu.Lock()
	defer s.countsMu.Unlock()
	w := s.filter.drainCounts(time.Now().UnixMilli())
	// What the counter gained since the last window, taken when the window is made: windows never overlap, and one that
	// is lost loses its counter with its counts.
	seen := s.stats.seen.Load()
	gained := seen - s.seenSent
	s.seenSent = seen
	if !s.enabled.Load() {
		return // recording was turned off: nothing is sent, what was counted before included
	}
	if w.overflow > 0 {
		s.exporter.noteDrop("counts_overflow", w.overflow)
	}
	if len(w.Counts) == 0 && gained == 0 {
		return
	}
	rec := map[string]any{
		"schema_version": 1, "service": s.cfg.service, "window_start": w.WindowStart, "window_s": w.WindowS, "counts": w.Counts,
	}
	if s.cfg.env != "" {
		rec["env"] = s.cfg.env
	}
	if gained > 0 {
		rec["seen"] = gained
	}
	s.exporter.enqueue("fingerprint_counts", rec, true)
}

// active returns the SDK state and the request's exchange when capture is on.
func active(ctx context.Context) (*sdkState, *exchange) {
	s := getState()
	if s == nil || !s.enabled.Load() {
		return nil, nil
	}
	x := fromContext(ctx)
	if x == nil {
		return s, nil
	}
	x.mu.Lock()
	done := x.finished
	x.mu.Unlock()
	if done {
		return s, nil
	}
	return s, x
}
