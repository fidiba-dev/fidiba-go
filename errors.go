package fidiba

// Errors: CaptureError for handled errors, and an slog.Handler that records error logs inside a request. Both mark
// the request as failed (kind "swallowed": the error did not reach the response status) and add a log_error effect.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
)

// CaptureError records a handled error on the current request.
func CaptureError(ctx context.Context, err error) {
	if err == nil {
		return
	}
	logError(ctx, errorText(err), appFrames(3))
}

// errorText is the text of an error of the app's. One that holds a nil pointer is an error too, and its method can panic.
func errorText(err error) (text string) {
	defer func() {
		if recover() != nil {
			text = fmt.Sprintf("%T", err)
		}
	}()
	return err.Error()
}

// isErr is errors.Is for an error of the app's, whose methods can panic too.
func isErr(err, target error) (is bool) {
	defer func() { _ = recover() }()
	return errors.Is(err, target)
}

func logError(ctx context.Context, msg string, frames []string) {
	s, x := active(ctx)
	if s == nil || x == nil {
		return
	}
	// The message is the request, as in Node and Python: for log_error the differ
	// compares only the request (internal/diff/exchange.go).
	e := x.addEffect(&rawEffect{kind: "log_error", request: map[string]any{"message": msg}})
	s.chargeFor(x, e, len(msg))
	x.setFailure(failure{"swallowed", msg, frames}, false)
}

// SlogHandler wraps h so error-level records logged with a request's context are captured.
func SlogHandler(h slog.Handler) slog.Handler { return &slogHandler{h} }

type slogHandler struct{ slog.Handler }

func (h *slogHandler) Handle(ctx context.Context, r slog.Record) error {
	// Once the client has gone, what the app logs is about that.
	if _, x := active(ctx); r.Level >= slog.LevelError && x != nil && !x.left() {
		msg := r.Message
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "err" || a.Key == "error" {
				msg += ": " + a.Value.Resolve().String()
				return false
			}
			return true
		})
		logError(ctx, msg, appFrames(3))
	}
	return h.Handler.Handle(ctx, r)
}

func (h *slogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &slogHandler{h.Handler.WithAttrs(attrs)}
}

func (h *slogHandler) WithGroup(name string) slog.Handler {
	return &slogHandler{h.Handler.WithGroup(name)}
}
