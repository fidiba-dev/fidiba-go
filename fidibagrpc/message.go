package fidibagrpc

import (
	"bytes"
	"encoding/json"
	"strconv"
	"sync"

	fidiba "github.com/fidiba-dev/fidiba-go"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/protoadapt"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Messages are recorded in protobuf's JSON form, which has the names of their fields for the redaction rules. One
// difference: values that JSON has only text for are marked as what they are, or the text could look like something to
// redact. 64-bit integers are numbers where a JSON number holds them exactly, and bytes are {"$b64": "..."}, as
// everywhere in a recording.

// held is a message kept until the exchange is processed, which can be while the call still runs.
type held struct {
	mu  sync.Mutex
	msg any // nil when it is not kept
}

// keep holds a copy of msg, since the app may change its own, and reports whether there was room for one.
func (h *held) keep(call *fidiba.Call, msg any) bool {
	m := asProto(msg)
	size := 0
	if m != nil {
		size = proto.Size(m)
	} else if b, err := json.Marshal(msg); err == nil { // another codec's
		size, msg = len(b), json.RawMessage(b)
	} else {
		return false
	}
	if size > maxMessage || !call.Replaying() && !call.Keep(size) {
		return false
	}
	if m != nil {
		msg = proto.Clone(m)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.msg = msg
	return true
}

// maxMessage is the size of the largest message that is recorded.
const maxMessage = 1 << 20

func (h *held) json() any {
	h.mu.Lock()
	msg := h.msg
	h.mu.Unlock()
	if msg == nil {
		return fidiba.NotKept
	}
	m := asProto(msg)
	if m == nil {
		return msg
	}
	b, err := protojson.Marshal(m)
	if err != nil {
		return fidiba.NotKept // a string that is not UTF-8, or an Any of a type this program does not have
	}
	v, err := parse(b)
	if err != nil {
		return fidiba.NotKept
	}
	return marked(v, m.ProtoReflect().Descriptor())
}

func asProto(m any) proto.Message {
	switch x := m.(type) {
	case proto.Message:
		return x
	case protoadapt.MessageV1:
		return protoadapt.MessageV2Of(x)
	}
	return nil
}

func parse(b []byte) (v any, err error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	err = d.Decode(&v)
	return v, err
}

const maxSafeInt = 1<<53 - 1

// marked marks the 64-bit integers and the bytes of a message in JSON.
func marked(v any, md protoreflect.MessageDescriptor) any {
	if md.FullName() == "google.protobuf.BytesValue" {
		return b64(v)
	}
	o, ok := v.(map[string]any)
	if !ok || md.FullName().Parent() == "google.protobuf" { // which has JSON forms of its own
		return v
	}
	for name, val := range o {
		fd := md.Fields().ByJSONName(name)
		if fd == nil {
			continue
		}
		switch x := val.(type) {
		case []any:
			for i := range x {
				x[i] = mark(x[i], fd)
			}
		case map[string]any:
			if !fd.IsMap() {
				o[name] = mark(val, fd)
				continue
			}
			for k := range x {
				x[k] = mark(x[k], fd.MapValue())
			}
		default:
			o[name] = mark(val, fd)
		}
	}
	return o
}

func mark(v any, fd protoreflect.FieldDescriptor) any {
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return marked(v, fd.Message())
	case protoreflect.BytesKind:
		return b64(v)
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind, protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		s, _ := v.(string)
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n <= maxSafeInt && n >= -maxSafeInt {
			return json.Number(s)
		}
	}
	return v
}

func b64(v any) any {
	if s, ok := v.(string); ok {
		return map[string]any{"$b64": s}
	}
	return v
}

// unmarked is raw with its bytes as protobuf's JSON has them.
func unmarked(raw json.RawMessage) json.RawMessage {
	if !bytes.Contains(raw, []byte(`"$b64"`)) {
		return raw
	}
	v, err := parse(raw)
	if err != nil {
		return raw
	}
	out, err := json.Marshal(unmark(v))
	if err != nil {
		return raw
	}
	return out
}

func unmark(v any) any {
	switch x := v.(type) {
	case []any:
		for i := range x {
			x[i] = unmark(x[i])
		}
	case map[string]any:
		if s, ok := x["$b64"].(string); ok && len(x) == 1 {
			return s
		}
		for k := range x {
			x[k] = unmark(x[k])
		}
	}
	return v
}

// read makes msg the recorded message raw. A message left out of the recording reads as an empty one.
func read(raw json.RawMessage, msg any) {
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	m := asProto(msg)
	if m == nil {
		_ = json.Unmarshal(raw, msg)
		return
	}
	raw = unmarked(raw)
	if (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, m) != nil {
		proto.Reset(m)
		fields(raw, m.ProtoReflect())
	}
}

// fields reads what it can of a message: redaction can leave text where a field takes bytes, a number or a time.
func fields(raw json.RawMessage, m protoreflect.Message) {
	var o map[string]json.RawMessage
	if json.Unmarshal(raw, &o) != nil {
		return
	}
	for name, val := range o {
		fd := m.Descriptor().Fields().ByJSONName(name)
		if fd == nil {
			continue
		}
		// one merges a message with nothing but v in this field into m, if it can be read.
		one := func(v any) bool {
			b, _ := json.Marshal(map[string]any{name: v})
			part := m.New()
			if (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(b, part.Interface()) != nil {
				return false
			}
			proto.Merge(m.Interface(), part.Interface())
			return true
		}
		if one(val) {
			continue
		}
		switch {
		case fd.IsList():
			var items []json.RawMessage
			_ = json.Unmarshal(val, &items)
			for _, item := range items {
				if !one([]any{item}) { // else it is at its place by now
					list := m.Mutable(fd).List()
					list.Append(rest(item, fd, list.NewElement()))
				}
			}
		case fd.IsMap():
			var entries map[string]json.RawMessage
			_ = json.Unmarshal(val, &entries)
			for k, item := range entries {
				if !one(map[string]any{k: item}) && one(map[string]any{k: empty(fd.MapValue())}) {
					entries := m.Mutable(fd).Map()
					entries.Range(func(mk protoreflect.MapKey, _ protoreflect.Value) bool {
						if mk.String() != k {
							return true
						}
						entries.Set(mk, rest(item, fd.MapValue(), entries.NewValue()))
						return false
					})
				}
			}
		case fd.Kind() == protoreflect.BytesKind || fd.Message() != nil:
			m.Set(fd, rest(val, fd, m.NewField(fd)))
		}
	}
}

// rest is what can be read of a value that is not valid as a whole; zero is an empty one.
func rest(raw json.RawMessage, fd protoreflect.FieldDescriptor, zero protoreflect.Value) protoreflect.Value {
	switch {
	case fd.Message() != nil:
		fields(raw, zero.Message())
	case fd.Kind() == protoreflect.BytesKind:
		var s string
		_ = json.Unmarshal(raw, &s)
		return protoreflect.ValueOfBytes([]byte(s))
	}
	return zero
}

// empty is the JSON of an empty value of a type.
func empty(fd protoreflect.FieldDescriptor) any {
	switch {
	case fd.Message() != nil:
		return struct{}{}
	case fd.Kind() == protoreflect.BoolKind:
		return false
	case fd.Kind() == protoreflect.BytesKind || fd.Kind() == protoreflect.StringKind:
		return ""
	}
	return 0
}
