package fidiba

// Nondeterminism (clock, random, id). Go has no safe way to patch time.Now or math/rand globally, so the app calls
// these instead where a value ends up in a response or a write. Inside a request they are recorded, and in replay
// mode they return the recorded values in order (algorithms.md 2.4). Elsewhere they return real values.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	mrand "math/rand/v2"
	"time"
)

const (
	ndLimitRecord     = 1000
	ndLimitProduction = 64
)

func ndValue(ctx context.Context, kind, source string, real func() any, fallback func(*replayCursor) any) any {
	s, x := active(ctx)
	if s == nil || x == nil {
		return real()
	}
	if x.replay != nil {
		x.mu.Lock()
		rec := x.replay.next(kind)
		var v any
		if rec != nil {
			v = recordedResponse(rec.Response)
		} else {
			v = fallback(x.replay)
		}
		x.mu.Unlock()
		x.addEffect(&rawEffect{kind: kind, key: source, response: mustRaw(v), responseIn: true})
		return v
	}
	v := real()
	limit := ndLimitRecord
	if s.mode() == ModeProduction {
		limit = ndLimitProduction
	}
	x.mu.Lock()
	x.ndCount++
	keep := x.ndCount <= limit
	x.mu.Unlock()
	if keep {
		x.addEffect(&rawEffect{kind: kind, key: source, shapeKey: source, response: v})
	}
	return v
}

func mustRaw(v any) json.RawMessage { return json.RawMessage(jsonString(v)) }

func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case float64:
		return x, true
	}
	return 0, false
}

// Now returns the current time; recorded in a request, replayed in replay mode. Values are kept to the millisecond
// like the other SDKs.
func Now(ctx context.Context) time.Time {
	v := ndValue(ctx, "clock", "time.Now",
		func() any { return json.Number(jsNumber(float64(time.Now().UnixMicro()) / 1000)) },
		func(c *replayCursor) any { return nil })
	if f, ok := asFloat(v); ok {
		return time.UnixMicro(int64(f * 1000))
	}
	// Recording exhausted: its last clock read (else its start) keeps replays deterministic.
	if _, x := active(ctx); x != nil {
		if x.replay != nil && !x.replay.clockFallback.IsZero() {
			return x.replay.clockFallback
		}
		return x.startedAt
	}
	return time.Now()
}

// Float64 returns a random number in [0, 1); recorded in a request, replayed in replay mode.
func Float64(ctx context.Context) float64 {
	v := ndValue(ctx, "random", "rand.Float64",
		func() any { return json.Number(jsNumber(mrand.Float64())) },
		func(c *replayCursor) any {
			b := c.fallbackBytes(6)
			n := uint64(0)
			for _, x := range b {
				n = n<<8 | uint64(x)
			}
			return json.Number(jsNumber(float64(n) / (1 << 48)))
		})
	f, _ := asFloat(v)
	return f
}

// IntN returns a random int in [0, n); derived from Float64 so it is recorded and replayed the same way.
func IntN(ctx context.Context, n int) int {
	if n <= 0 {
		return 0
	}
	return int(Float64(ctx) * float64(n))
}

// NewUUID returns a random (version 4) UUID string; recorded in a request, replayed in replay mode.
func NewUUID(ctx context.Context) string {
	v := ndValue(ctx, "id", "uuid.New",
		func() any {
			var b [16]byte
			_, _ = rand.Read(b[:])
			return formatUUID(b[:])
		},
		func(c *replayCursor) any { return formatUUID(c.fallbackBytes(16)) })
	s, _ := v.(string)
	return s
}

func formatUUID(b []byte) string {
	u := make([]byte, 16)
	copy(u, b)
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	h := hex.EncodeToString(u)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
