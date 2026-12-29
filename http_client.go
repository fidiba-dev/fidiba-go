package fidiba

// Outbound HTTP (http_out): wrap the transport of the clients the app uses:
//
//	client := &http.Client{Transport: fidiba.Transport(http.DefaultTransport)}
//
// In replay mode, calls inside a replayed request are answered from the recording and never reach the network.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Transport records or replays the requests made through base (http.DefaultTransport when nil).
func Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &transport{base: base}
}

type transport struct{ base http.RoundTripper }

// CloseIdleConnections is what http.Client calls.
func (t *transport) CloseIdleConnections() {
	if c, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	s, x := active(req.Context())
	if s == nil || x == nil {
		return t.base.RoundTrip(req)
	}
	limit := s.cfg.maxBodyBytes
	var body []byte
	truncated := false
	if req.Body != nil && req.Body != http.NoBody {
		// Read at most limit+1 bytes to record and key the body, then send a body that replays them followed by
		// the rest, without buffering large uploads. The caller's request is not modified (RoundTripper contract).
		orig := req.Body
		prefix, err := io.ReadAll(io.LimitReader(orig, int64(limit)+1))
		if err != nil {
			orig.Close()
			return nil, err
		}
		out := req.Clone(req.Context())
		if len(prefix) <= limit {
			orig.Close()
			out.Body = io.NopCloser(bytes.NewReader(prefix))
			out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(prefix)), nil }
			body = prefix
		} else {
			out.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(prefix), orig), orig}
			// out.GetBody stays the caller's: it rebuilds the whole body.
			body, truncated = prefix[:limit], true
		}
		req = out
	}
	u := req.URL.String()
	key := "" // when recording it is made of the redacted request, later
	if x.replay != nil {
		key = HTTPKey(req.Method, u, body)
	}
	raw := httpRequest{Method: req.Method, URL: u, Header: req.Header.Clone(), Body: body, Truncated: truncated}
	c := beginCall(req.Context(), "http_out", targetHost(u), key, raw, HTTPShapeKey(req.Method, u))
	if c.replaying() {
		if req.Body != nil {
			req.Body.Close() // never sent
		}
		rec, err := c.recorded()
		if err != nil {
			return nil, err
		}
		return responseFromRecorded(req, rec), nil
	}
	if c != nil {
		s.chargeFor(x, c.eff, len(body)+len(u)+sizeOfHeader(raw.Header))
	}
	res, err := t.base.RoundTrip(req)
	if c == nil {
		return res, err
	}
	if err != nil {
		// http.Client's Timeout is the deadline of a context: the error does not say so. The client also cancels
		// the request by a timer of its own, which can fire just before the context's: ask the clock, not its Err.
		if d, ok := req.Context().Deadline(); ok && !time.Now().Before(d) && err != context.DeadlineExceeded {
			c.end(nil, timeout(errorText(err)))
		} else {
			c.end(nil, err)
		}
		return nil, err
	}
	if res == nil { // http.Client makes it an error
		c.end(nil, errors.New("the transport returned no response"))
		return nil, nil
	}
	s.chargeFor(x, c.eff, sizeOfHeader(res.Header))
	if res.Body == nil { // of a transport of the app's own: http.Client gives it an empty one
		status, header := res.StatusCode, res.Header.Clone()
		c.end(func() any { return httpResponse{Status: status, Header: header} }, nil)
		return res, nil
	}
	ct := mediaType(res.Header.Get("content-type"))
	if ct == "text/event-stream" || ct == "application/x-ndjson" {
		status, header := res.StatusCode, res.Header.Clone()
		c.end(func() any { return httpResponse{Status: status, Header: header, Truncated: true} }, nil)
		return res, nil
	}
	if res.StatusCode == http.StatusSwitchingProtocols {
		// What follows is another protocol, not a body, and the app writes to it too (net/http makes it an
		// io.ReadWriteCloser): it is handed over as it is.
		status, header := res.StatusCode, res.Header.Clone()
		c.end(func() any { return httpResponse{Status: status, Header: header} }, nil)
		return res, nil
	}
	tb := &clientTee{rc: res.Body, limit: limit, s: s, x: x, left: res.ContentLength,
		ended: req.Method == http.MethodHead || res.Body == http.NoBody}
	res.Body = tb
	status, header := res.StatusCode, res.Header.Clone()
	// The body is recorded as far as the app read it when the exchange is processed.
	c.end(func() any {
		b, trunc := tb.kept(first(header, "content-type"))
		return httpResponse{Status: status, Header: header, Body: b, Truncated: trunc}
	}, nil)
	return res, nil
}

func responseFromRecorded(req *http.Request, rec any) *http.Response {
	status := 200
	if n, ok := objGet(rec, "status").(interface{ Int64() (int64, error) }); ok {
		if v, err := n.Int64(); err == nil {
			status = int(v)
		}
	}
	header := http.Header{}
	if h, ok := objGet(rec, "headers").(*Object); ok {
		for _, k := range h.Keys {
			if vals, ok := h.Vals[k].([]any); ok {
				for _, v := range vals {
					if sv, ok := v.(string); ok {
						header.Add(k, sv)
					}
				}
			}
		}
	}
	var body []byte
	if b := objStr(rec, "body"); b != "" {
		body, _ = base64.StdEncoding.DecodeString(b)
	}
	// Recorded bodies are decoded (algorithms.md 8.3). An app that asked for an encoding itself gets the body encoded
	// again as recorded; one the SDK can't produce is served decoded without the header.
	if enc := header.Get("content-encoding"); enc != "" && len(body) > 0 && !strings.EqualFold(enc, "identity") {
		if b, ok := encodeContent(body, enc); ok {
			body = b
		} else {
			header.Del("content-encoding")
		}
	}
	length := int64(len(body))
	if req.Method == http.MethodHead { // it says how long the answer to a GET is
		length = -1
		if n, err := strconv.ParseInt(header.Get("content-length"), 10, 64); err == nil {
			length = n
		}
	} else {
		header.Del("content-length")
	}
	var rest io.Reader = bytes.NewReader(body)
	if cut, _ := objGet(rec, "body_truncated").(bool); (cut || objStr(rec, "body_dropped") == "truncated") && req.Method != http.MethodHead {
		rest, length = io.MultiReader(rest, cutBody{}), -1
	}
	return &http.Response{
		Status: strings.TrimSpace(strconv.Itoa(status) + " " + http.StatusText(status)), StatusCode: status, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: header, Body: io.NopCloser(rest), ContentLength: length, Request: req,
	}
}

// cutBody ends a replayed body of which the recording has only the start.
type cutBody struct{}

func (cutBody) Read([]byte) (int, error) {
	return 0, errors.New("fidiba replay: the recording has only the start of this body")
}

// clientTee keeps up to limit bytes of what the app reads from a response body. Its fields after x are guarded by
// x.mu: the app may still be reading while the exchange is processed.
type clientTee struct {
	rc    io.ReadCloser
	limit int
	s     *sdkState
	x     *exchange
	buf   []byte
	total int
	left  int64 // of the content-length; negative when it is not known
	ended bool
	full  bool // the budget was spent once: nothing is kept after the gap that left, or the two sides of it would join
}

func (t *clientTee) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n == 0 && err != io.EOF {
		return n, err
	}
	t.x.mu.Lock()
	defer t.x.mu.Unlock()
	t.total += n
	t.left -= int64(n)
	t.ended = t.ended || err == io.EOF
	if take := min(t.limit-len(t.buf), n); take > 0 && t.x.bodies && !t.full {
		if t.s.reserve(t.x, take) {
			t.buf = append(t.buf, p[:take]...)
		} else {
			t.full = true
		}
	}
	return n, err
}

func (t *clientTee) Close() error { return t.rc.Close() }

// kept is what was kept, and whether it is only the start of what was sent.
func (t *clientTee) kept(contentType string) ([]byte, bool) {
	t.x.mu.Lock()
	buf, total, atEnd := t.buf, t.total, t.ended || t.left == 0
	t.x.mu.Unlock()
	if total > len(buf) {
		return buf, true
	}
	return buf, !atEnd && !wholeJSON(contentType, buf) // parses the body: not under the lock a Read takes
}
