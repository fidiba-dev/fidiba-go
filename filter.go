package fidiba

// In-process filter (design component 4; algorithms.md section 6).

import (
	"container/list"
	"math/rand/v2"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxFingerprints  = 65536
	failureCapPerMin = 10
	maxCounts        = 10000
	countedRouteMax  = 2048 // longest route a counts window holds: they stay in memory until it is sent
	newShapeRate     = 50.0 // per second
	newShapeBurst    = 200.0
)

// latencyBoundsMS are the upper bounds of the counts histogram (internal/recording.LatencyBucketBoundsMS).
var latencyBoundsMS = []float64{5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000}

type seenEntry struct {
	fp                     string
	hour, failMinute, sent int64
}

type fpCount struct {
	Fingerprint      string  `json:"fingerprint"`
	Route            string  `json:"route"`
	Method           string  `json:"method"`
	StatusClass      string  `json:"status_class"`
	Count            int64   `json:"count"`
	Failures         int64   `json:"failures"`
	LatencyMSBuckets []int64 `json:"latency_ms_buckets"`
}

type countsWindow struct {
	WindowStart string     `json:"window_start"`
	WindowS     int64      `json:"window_s"`
	Counts      []*fpCount `json:"counts"`
	overflow    int64
}

type filter struct {
	mu           sync.Mutex
	repeatSample float64
	rand         func() float64
	seen         map[string]*list.Element
	lru          *list.List
	known        map[string]bool
	counts       map[string]*fpCount
	order        []string
	overflow     int64
	windowStart  int64 // ms
	tokens       float64
	tokensAt     int64
}

func newFilter(repeatSample float64, nowMS int64) *filter {
	return &filter{
		repeatSample: repeatSample, rand: rand.Float64, seen: map[string]*list.Element{}, lru: list.New(),
		known: map[string]bool{}, counts: map[string]*fpCount{}, windowStart: nowMS, tokens: newShapeBurst,
	}
}

func (f *filter) setRepeatSample(rate float64) {
	f.mu.Lock()
	f.repeatSample = rate
	f.mu.Unlock()
}

func (f *filter) setKnown(fps []string) {
	m := make(map[string]bool, len(fps))
	for _, fp := range fps {
		m[fp] = true
	}
	f.mu.Lock()
	f.known = m
	f.mu.Unlock()
}

type decideMeta struct {
	route, method, statusClass string
	failed                     bool
	durationMS                 float64
}

// forget undoes the "seen" mark of a decision whose exchange was not sent, so a later request can send it.
func (f *filter) forget(fp, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	el := f.seen[fp]
	if el == nil {
		return
	}
	s := el.Value.(*seenEntry)
	switch reason {
	case "new_shape":
		f.lru.Remove(el)
		delete(f.seen, fp)
	case "hourly_sample":
		s.hour = -1
	case "failure":
		if s.sent > 0 {
			s.sent--
		}
	}
}

// decide returns why to send the exchange in full, or "" to count it only. It always counts.
func (f *filter) decide(fp string, m decideMeta, nowMS int64) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.count(fp, m)
	hour, minute := nowMS/3_600_000, nowMS/60_000
	el := f.seen[fp]
	isNew := el == nil && !f.known[fp]
	if isNew && !m.failed && !f.takeToken(nowMS) {
		return "" // stays unseen: a later request may still send it
	}
	var s *seenEntry
	if el != nil {
		f.lru.MoveToBack(el)
		s = el.Value.(*seenEntry)
	} else {
		s = &seenEntry{fp: fp, hour: -1, failMinute: -1}
		if !isNew && !m.failed {
			s.hour = hour // known: Fidiba has a recent full capture, so this hour's sample is taken as sent
		}
		f.seen[fp] = f.lru.PushBack(s)
		if f.lru.Len() > maxFingerprints {
			old := f.lru.Front()
			f.lru.Remove(old)
			delete(f.seen, old.Value.(*seenEntry).fp)
		}
	}
	if m.failed {
		if s.failMinute != minute {
			s.failMinute, s.sent = minute, 0
		}
		if s.sent < failureCapPerMin {
			s.sent++
			s.hour = hour
			return "failure"
		}
		return ""
	}
	if isNew {
		s.hour = hour
		return "new_shape"
	}
	if s.hour != hour {
		s.hour = hour
		return "hourly_sample"
	}
	if f.rand() < f.repeatSample {
		return "random_sample"
	}
	return ""
}

func (f *filter) takeToken(nowMS int64) bool {
	f.tokens = min(newShapeBurst, f.tokens+float64(nowMS-f.tokensAt)/1000*newShapeRate)
	f.tokensAt = nowMS
	if f.tokens < 1 {
		return false
	}
	f.tokens--
	return true
}

func (f *filter) count(fp string, m decideMeta) {
	c := f.counts[fp]
	if c == nil {
		if len(f.counts) >= maxCounts || len(m.route) > countedRouteMax && utf8.RuneCountInString(m.route) > countedRouteMax {
			f.overflow++
			return
		}
		c = &fpCount{Fingerprint: fp, Route: m.route, Method: m.method, StatusClass: m.statusClass, LatencyMSBuckets: make([]int64, len(latencyBoundsMS)+1)}
		f.counts[fp] = c
		f.order = append(f.order, fp)
	}
	c.Count++
	if m.failed {
		c.Failures++
	}
	i := 0
	for i < len(latencyBoundsMS) && m.durationMS > latencyBoundsMS[i] {
		i++
	}
	c.LatencyMSBuckets[i]++
}

// drainCounts takes the counts for the current window and starts a new one. There may be none.
func (f *filter) drainCounts(nowMS int64) *countsWindow {
	f.mu.Lock()
	defer f.mu.Unlock()
	start := f.windowStart
	f.windowStart = nowMS
	overflow := f.overflow
	f.overflow = 0
	w := &countsWindow{
		WindowStart: time.UnixMilli(start).UTC().Format("2006-01-02T15:04:05.000Z"),
		WindowS:     max(1, (nowMS-start+500)/1000),
		Counts:      []*fpCount{},
		overflow:    overflow,
	}
	for _, fp := range f.order {
		w.Counts = append(w.Counts, f.counts[fp])
	}
	f.counts, f.order = map[string]*fpCount{}, nil
	return w
}
