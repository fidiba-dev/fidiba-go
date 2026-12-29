// Package fidibagrpc records and replays the calls an app makes to gRPC services (google.golang.org/grpc).
//
//	conn, err := grpc.NewClient(addr, creds,
//		grpc.WithChainUnaryInterceptor(fidibagrpc.UnaryClientInterceptor()),
//		grpc.WithChainStreamInterceptor(fidibagrpc.StreamClientInterceptor()))
//	pb.NewOrdersClient(conn).Get(ctx, req) // with the request's context
//
// In replay mode, calls made for a replayed request are answered from the recording and never reach the service.
// Messages and status are recorded; metadata, and the details of a status, are not. Requests the app itself serves over
// gRPC are not captured.
package fidibagrpc

import (
	"context"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"

	fidiba "github.com/fidiba-dev/fidiba-go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// UnaryClientInterceptor records and replays calls of one request and one response.
func UnaryClientInterceptor() grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		if !fidiba.Captured(ctx) {
			return invoker(ctx, method, req, reply, cc, opts...)
		}
		sent := &held{}
		call := start(ctx, method, cc, sent.json)
		sent.keep(call, req)
		if call.Replaying() {
			raw, err := call.Recorded()
			if err != nil {
				err = statusError(err)
			} else {
				read(raw, reply)
			}
			finished(opts, err)
			return err
		}
		err := invoker(ctx, method, req, reply, cc, opts...)
		if err != nil {
			call.End(nil, err)
			return err
		}
		got := &held{}
		got.keep(call, reply)
		call.End(got.json, nil)
		return nil
	}
}

// StreamClientInterceptor records and replays streaming calls: each is one call, with the messages of each direction in
// order.
func StreamClientInterceptor() grpc.StreamClientInterceptor {
	return func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
		if !fidiba.Captured(ctx) {
			return streamer(ctx, desc, cc, method, opts...)
		}
		var sent, got messages
		call := start(ctx, method, cc, sent.json)
		sent.call, got.call = call, call
		if call.Replaying() {
			raw, err := call.Recorded()
			s := &replayed{sent: &sent, err: io.EOF, opts: opts, one: !desc.ServerStreams}
			s.ctx, s.end = context.WithCancel(ctx)
			if err != nil {
				s.err = statusError(err)
				s.stops = desc.ClientStreams
			}
			var recorded struct {
				Messages  []json.RawMessage
				Truncated bool
			}
			_ = json.Unmarshal(raw, &recorded)
			if recorded.Truncated && err == nil {
				s.err = status.Error(codes.Unknown, "fidiba: the recording has only the first messages of this stream, or those that were read when it was made")
			}
			s.messages = recorded.Messages
			return s, nil
		}
		inner, err := streamer(ctx, desc, cc, method, opts...)
		if err != nil {
			call.End(nil, err)
			return nil, err
		}
		got.open = true
		call.End(got.json, nil)
		return &recordedStream{ClientStream: inner, call: call, sent: &sent, got: &got, one: !desc.ServerStreams}, nil
	}
}

func start(ctx context.Context, method string, cc *grpc.ClientConn, request func() any) *fidiba.Call {
	target := ""
	if cc != nil { // as in a test that calls the interceptor itself
		target = endpoint(cc.Target())
	}
	return fidiba.StartCall(ctx, fidiba.CallStart{Kind: "grpc_out", Target: target, Key: method, Request: request})
}

// endpoint is a target without the scheme that says how to resolve it: "dns:///orders:443" is "orders:443".
func endpoint(target string) string {
	if _, rest, ok := strings.Cut(target, "://"); ok {
		if _, e, ok := strings.Cut(rest, "/"); ok {
			return e
		}
	}
	return target
}

// maxMessages is how many messages of a stream are recorded, each way.
const maxMessages = 1000

// messages are those of one direction of a stream.
type messages struct {
	call *fidiba.Call
	mu   sync.Mutex
	list []*held
	over bool // there were too many
	open bool // the app has not read them to the end: it does not know of the rest, if any
}

// add keeps a message, unless there are too many.
func (m *messages) add(msg any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := &held{}
	if m.over = m.over || len(m.list) == maxMessages || !h.keep(m.call, msg); !m.over {
		m.list = append(m.list, h)
	}
}

func (m *messages) end() {
	m.mu.Lock()
	m.open = false
	m.mu.Unlock()
}

func (m *messages) json() any {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := make([]any, len(m.list))
	for i, h := range m.list {
		if list[i] = h.json(); list[i] == fidiba.NotKept {
			return fidiba.NotKept
		}
	}
	out := map[string]any{"messages": list}
	if m.over || m.open {
		out["truncated"] = true
	}
	return out
}

type recordedStream struct {
	grpc.ClientStream
	call      *fidiba.Call
	sent, got *messages
	one       bool // the service answers with one message, and the call ends with it
}

func (s *recordedStream) SendMsg(m any) error {
	s.sent.add(m)
	return s.ClientStream.SendMsg(m)
}

func (s *recordedStream) RecvMsg(m any) error {
	err := s.ClientStream.RecvMsg(m)
	switch err {
	case nil:
		s.got.add(m)
		if s.one {
			s.got.end()
		}
		s.call.End(s.got.json, nil)
	case io.EOF:
		s.got.end()
		s.call.End(s.got.json, nil)
	default:
		s.got.end()
		s.call.End(nil, err)
	}
	return err
}

// replayed is a stream answered from the recording: what the service sent, then how the call ended.
type replayed struct {
	ctx      context.Context // until the call ends, as live: a sender can wait for it
	end      context.CancelFunc
	opts     []grpc.CallOption
	sent     *messages
	mu       sync.Mutex
	messages []json.RawMessage
	err      error
	stops    bool // the call failed while the app could still send
	sends    int
	one      bool // the service answers with one message, and the call ends with it
	ended    bool
}

func (s *replayed) Header() (metadata.MD, error) { return metadata.MD{}, nil }
func (s *replayed) Trailer() metadata.MD         { return metadata.MD{} }
func (s *replayed) CloseSend() error             { return nil }
func (s *replayed) Context() context.Context     { return s.ctx }

// SendMsg fails once the call has ended. The recording does not say when that was for an app that only sends, so one
// whose call failed is stopped after as many messages as can be recorded.
func (s *replayed) SendMsg(m any) error {
	s.sent.add(m)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sends++
	if s.ended || s.stops && s.sends > maxMessages {
		return io.EOF
	}
	return nil
}

func (s *replayed) RecvMsg(m any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ctx.Err(); err != nil && !s.ended {
		s.messages, s.err = nil, status.FromContextError(err).Err()
	}
	if len(s.messages) == 0 {
		s.finish()
		return s.err
	}
	read(s.messages[0], m)
	s.messages = s.messages[1:]
	if s.one && s.err == io.EOF {
		s.finish()
	}
	return nil
}

func (s *replayed) finish() {
	if !s.ended {
		s.ended = true
		s.end()
		finished(s.opts, s.err)
	}
}

// finished tells the app that a replayed call ended, as grpc does.
func finished(opts []grpc.CallOption, err error) {
	if err == io.EOF {
		err = nil
	}
	for _, o := range opts {
		if o, ok := o.(grpc.OnFinishCallOption); ok {
			o.OnFinish(err)
		}
	}
}

var statusText = regexp.MustCompile(`(?s)^rpc error: code = (\w+(?:\(\d+\))?) desc = (.*)$`)

// statusError is a recorded error with the status its text gives.
func statusError(err error) error {
	m := statusText.FindStringSubmatch(err.Error())
	if m == nil {
		return err
	}
	for c := codes.OK + 1; c <= codes.Unauthenticated; c++ {
		if c.String() == m[1] {
			return status.Error(c, m[2])
		}
	}
	if n, ok := strings.CutPrefix(m[1], "Code("); ok { // one of the service's own
		if c, err := strconv.ParseUint(strings.TrimSuffix(n, ")"), 10, 32); err == nil {
			return status.Error(codes.Code(c), m[2])
		}
	}
	return status.Error(codes.Unknown, m[2])
}
