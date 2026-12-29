package fidibaredis

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"math/big"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	fidiba "github.com/fidiba-dev/fidiba-go"
	"github.com/redis/go-redis/v9"
)

// Every go-redis command has a Val and a SetVal of its own type, which its interface does not mention. A reply is
// recorded from what Val returns, as JSON, and replayed by reading that JSON as the type SetVal takes. JSON cannot say
// everything a reply can hold, so these objects stand for the rest:
//
//	{"$b64": "..."}     bytes that are no text
//	{"$bigint": "..."}  an integer a JSON number could change
//	{"$float": 1}       a float where any type could be, which would read as an integer
//	"Infinity", "NaN"   a float JSON has no number for
//	{"$error": "..."}   an error in an array
//	{"$map": ...}       a map whose keys need not be strings: an object, or pairs when one is not
//
// The value is copied as it is read: it is the app's from then on.

// maxReply is the size of the largest reply that is recorded.
const maxReply = 1 << 20

var (
	timeType     = reflect.TypeFor[time.Time]()
	bigType      = reflect.TypeFor[*big.Int]()
	errorType    = reflect.TypeFor[error]()
	keyValueType = reflect.TypeFor[redis.KeyValue]()
)

// replyOf is the reply of a command that succeeded, and its size.
func replyOf(cmd redis.Cmder) (any, int) {
	switch cmd.(type) {
	case *redis.RawWriteToCmd, *redis.ZeroCopyStringCmd:
		return fidiba.NotKept, 0 // it went to the app's own writer or buffer
	}
	val := reflect.ValueOf(cmd).MethodByName("Val")
	if !val.IsValid() || val.Type().NumIn() != 0 {
		return fidiba.NotKept, 0 // a command type of the app's own
	}
	w := walk{}
	results := val.Call(nil)
	if len(results) == 1 {
		// The long replies of most apps: only copied here, on the app's time.
		switch v := results[0].Interface().(type) {
		case []string:
			for _, s := range v {
				w.size += 16 + len(s)
			}
			return w.later(slices.Clone(v), v == nil)
		case map[string]string:
			for k, s := range v {
				w.size += 16 + len(k) + len(s)
			}
			return w.later(maps.Clone(v), v == nil)
		}
	}
	out := make([]any, len(results))
	for i, r := range results {
		out[i] = w.plain(r, 0)
	}
	switch {
	case w.size > maxReply:
		return fidiba.NotKept, 0
	case len(out) == 1:
		return out[0], w.size
	}
	return out, w.size
}

type walk struct{ size int }

// later is a reply of w.size bytes that is made when the exchange is sent.
func (w *walk) later(v any, none bool) (any, int) {
	if none {
		return nil, 16
	}
	if w.size += 16; w.size > maxReply {
		return fidiba.NotKept, 0
	}
	return func() any { return (&walk{size: -w.size}).plain(reflect.ValueOf(v), 0) }, w.size
}

func (w *walk) plain(v reflect.Value, depth int) any {
	if w.size += 16; w.size > maxReply || depth > 32 {
		return nil
	}
	switch {
	case v.Kind() == reflect.Invalid:
		return nil
	case v.Type() == timeType:
		return v.Interface().(time.Time).Format(time.RFC3339Nano)
	case v.Type() == bigType && !v.IsNil():
		return tagged("$bigint", v.Interface().(*big.Int).String())
	case v.Type() == keyValueType:
		kv := v.Interface().(redis.KeyValue) // so that the rules for names see this one
		return map[string]any{kv.Key: w.text(kv.Value)}
	}
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return nil
		}
		e := v.Elem()
		if err, ok := e.Interface().(error); ok {
			return tagged("$error", w.text(err.Error()))
		}
		if e.Kind() == reflect.Float64 {
			return tagged("$float", float(e.Float()))
		}
		return w.plain(e, depth)
	case reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		return w.plain(v.Elem(), depth+1)
	case reflect.String:
		return w.text(v.String())
	case reflect.Bool:
		return v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return v.Uint()
	case reflect.Float32, reflect.Float64:
		return float(v.Float())
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice {
			if v.IsNil() {
				return nil
			}
			if v.Type().Elem().Kind() == reflect.Uint8 {
				return w.text(string(v.Bytes()))
			}
		}
		out := make([]any, 0, min(v.Len(), 1024))
		for i := 0; i < v.Len() && w.size <= maxReply; i++ {
			out = append(out, w.plain(v.Index(i), depth+1))
		}
		return out
	case reflect.Map:
		return w.object(v, depth)
	case reflect.Struct:
		out := map[string]any{}
		for i := range v.NumField() {
			if f := v.Type().Field(i); f.IsExported() {
				w.size += len(f.Name)
				out[f.Name] = w.plain(v.Field(i), depth+1)
			}
		}
		return out
	}
	return nil
}

func (w *walk) object(v reflect.Value, depth int) any {
	if v.IsNil() {
		return nil
	}
	names := map[string]any{}
	var pairs []any
	stringKeys := v.Type().Key().Kind() == reflect.String
	for it := v.MapRange(); it.Next() && w.size <= maxReply; {
		k, val := it.Key(), w.plain(it.Value(), depth+1)
		if k.Kind() == reflect.Interface {
			k = k.Elem()
		}
		if k.Kind() == reflect.String && pairs == nil {
			w.size += k.Len()
			names[k.String()] = val
			continue
		}
		if pairs == nil {
			pairs = []any{}
			for name, val := range names {
				pairs = append(pairs, []any{name, val})
			}
		}
		pairs = append(pairs, []any{w.plain(it.Key(), depth+1), val})
	}
	switch {
	case stringKeys:
		return names
	case pairs == nil:
		return tagged("$map", names)
	}
	slices.SortFunc(pairs, func(a, b any) int { return bytes.Compare(fmt.Append(nil, a), fmt.Append(nil, b)) })
	return tagged("$map", pairs)
}

func (w *walk) text(s string) any {
	w.size += len(s)
	return text(s)
}

// text is s, or its bytes when it is no text.
func text(s string) any {
	if utf8.ValidString(s) {
		return s
	}
	return []byte(s)
}

// float is f, or its name when JSON has no number for it.
func float(f float64) any {
	switch {
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case math.IsNaN(f):
		return "NaN"
	}
	return f
}

func tagged(tag string, v any) map[string]any { return map[string]any{tag: v} }

// setReply gives cmd a recorded reply. A part the redactor replaced with something its type cannot hold is left empty.
func setReply(cmd redis.Cmder, raw json.RawMessage) {
	set := reflect.ValueOf(cmd).MethodByName("SetVal")
	if !set.IsValid() || len(raw) == 0 {
		return
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return
	}
	parts := []any{v}
	if n := set.Type().NumIn(); n > 1 {
		if parts, _ = v.([]any); len(parts) != n {
			return
		}
	}
	args := make([]reflect.Value, len(parts))
	for i, p := range parts {
		args[i] = reflect.New(set.Type().In(i)).Elem()
		fill(args[i], p)
	}
	set.Call(args)
}

// setVal gives cmd a reply of one string.
func setVal(cmd redis.Cmder, s string) {
	raw, _ := json.Marshal(s)
	setReply(cmd, raw)
}

func fill(dst reflect.Value, v any) {
	if v == nil {
		return
	}
	switch dst.Type() {
	case timeType:
		if s, ok := v.(string); ok {
			if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
				dst.Set(reflect.ValueOf(t))
			}
		}
		return
	case errorType:
		if s, ok := untag(v, "$error").(string); ok {
			dst.Set(reflect.ValueOf(replyError(errors.New(s))))
		}
		return
	case keyValueType:
		o, _ := v.(map[string]any)
		for k, val := range o {
			dst.FieldByName("Key").SetString(k)
			fill(dst.FieldByName("Value"), val)
		}
		return
	}
	switch dst.Kind() {
	case reflect.Interface:
		if x := loose(v); x != nil {
			dst.Set(reflect.ValueOf(x))
		}
	case reflect.Pointer:
		dst.Set(reflect.New(dst.Type().Elem()))
		fill(dst.Elem(), v)
	case reflect.String:
		dst.SetString(asText(v))
	case reflect.Bool:
		b, _ := v.(bool)
		dst.SetBool(b)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if n, err := strconv.ParseInt(asNumber(v), 10, 64); err == nil {
			dst.SetInt(n)
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if n, err := strconv.ParseUint(asNumber(v), 10, 64); err == nil {
			dst.SetUint(n)
		}
	case reflect.Float32, reflect.Float64:
		if f, ok := asFloat(v); ok {
			dst.SetFloat(f)
		}
	case reflect.Slice:
		if dst.Type().Elem().Kind() == reflect.Uint8 {
			dst.SetBytes([]byte(asText(v)))
			return
		}
		list, ok := v.([]any)
		if !ok {
			return
		}
		dst.Set(reflect.MakeSlice(dst.Type(), len(list), len(list)))
		for i, e := range list {
			fill(dst.Index(i), e)
		}
	case reflect.Array:
		list, _ := v.([]any)
		for i := range min(len(list), dst.Len()) {
			fill(dst.Index(i), list[i])
		}
	case reflect.Map:
		o, ok := v.(map[string]any)
		if !ok {
			return
		}
		dst.Set(reflect.MakeMapWithSize(dst.Type(), len(o)))
		for k, e := range o {
			val := reflect.New(dst.Type().Elem()).Elem()
			fill(val, e)
			dst.SetMapIndex(reflect.ValueOf(k).Convert(dst.Type().Key()), val)
		}
	case reflect.Struct:
		o, _ := v.(map[string]any)
		for k, e := range o {
			if f, ok := dst.Type().FieldByName(k); ok && f.IsExported() {
				fill(dst.FieldByIndex(f.Index), e)
			}
		}
	}
}

// loose is v as go-redis returns it where a reply can be of any type.
func loose(v any) any {
	switch x := v.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n
		}
		f, _ := x.Float64()
		return f
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = loose(e)
		}
		return out
	case map[string]any:
		if s, ok := untag(x, "$error").(string); ok {
			return replyError(errors.New(s))
		}
		if f := untag(x, "$float"); f != nil {
			n, _ := asFloat(f)
			return n
		}
		if s, ok := untag(x, "$bigint").(string); ok {
			if n, err := strconv.ParseInt(s, 10, 64); err == nil {
				return n
			}
			if n, ok := new(big.Int).SetString(s, 10); ok {
				return n
			}
			return s
		}
		if untag(x, "$b64") != nil {
			return asText(x)
		}
		switch m := untag(x, "$map").(type) {
		case map[string]any:
			out := make(map[any]any, len(m))
			for k, e := range m {
				out[k] = loose(e)
			}
			return out
		case []any:
			out := make(map[any]any, len(m))
			for _, p := range m {
				if kv, ok := p.([]any); ok && len(kv) == 2 {
					if k := loose(kv[0]); k == nil || reflect.TypeOf(k).Comparable() {
						out[k] = loose(kv[1])
					}
				}
			}
			return out
		}
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = loose(e)
		}
		return out
	}
	return v
}

// untag is what an object with only the given key holds, or nil.
func untag(v any, tag string) any {
	if o, ok := v.(map[string]any); ok && len(o) == 1 {
		return o[tag]
	}
	return nil
}

func asText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	}
	if s, ok := untag(v, "$b64").(string); ok {
		b, _ := base64.StdEncoding.DecodeString(s)
		return string(b)
	}
	return ""
}

func asNumber(v any) string {
	if s, ok := untag(v, "$bigint").(string); ok {
		return s
	}
	return asText(v)
}

func asFloat(v any) (float64, bool) {
	f, err := strconv.ParseFloat(asText(v), 64) // which knows the names float gives
	return f, err == nil
}

// serverError is the kind of text Redis answers with: a code in capitals first.
var serverError = regexp.MustCompile(`^[A-Z][A-Z0-9_]+( |$)`)

// replyError is a recorded error as the app compares it: go-redis' own errors by identity, and those of the server by
// their type (redis.HasErrorPrefix, redis.Error).
func replyError(err error) error {
	var unmatched *fidiba.UnmatchedCallError
	if errors.As(err, &unmatched) {
		return err
	}
	switch s := err.Error(); {
	case s == redis.Nil.Error():
		return redis.Nil
	case s == redis.TxFailedErr.Error():
		return redis.TxFailedErr
	case s == context.DeadlineExceeded.Error():
		return context.DeadlineExceeded
	case s == context.Canceled.Error():
		return context.Canceled
	case s == io.EOF.Error(): // which is no code of the server's
		return io.EOF
	case s == redis.ErrPoolTimeout.Error():
		return redis.ErrPoolTimeout
	case s == redis.ErrPoolExhausted.Error():
		return redis.ErrPoolExhausted
	case s == redis.ErrClosed.Error():
		return redis.ErrClosed
	case serverError.MatchString(s):
		// The type of redis.Nil, which go-redis does not export.
		e := reflect.New(reflect.TypeOf(redis.Nil)).Elem()
		e.SetString(s)
		return e.Interface().(error)
	}
	return err
}
