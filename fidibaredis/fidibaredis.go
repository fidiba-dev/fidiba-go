// Package fidibaredis records and replays the commands an app sends with go-redis (github.com/redis/go-redis/v9).
//
//	client := redis.NewClient(opts)
//	client.AddHook(fidibaredis.NewHook())
//	client.Get(ctx, "cart:7") // with the request's context
//
// A cluster client or a ring needs its hook, and fidibaredis.NewClient as the NewClient of its options: Watch, and the
// clients ForEachMaster and its like give the app, use the client of a node, which has only hooks of its own. Without it
// what they do is not recorded, and reaches Redis in a replay.
//
// In replay mode, commands sent for a replayed request are answered from the recording and never reach Redis. Not
// recorded: subscriptions, and commands go-redis sends later with a context of its own (AutoPipeline). A client that
// WithTimeout returns has no hooks: add this one to it again, or its commands reach Redis in a replay too.
package fidibaredis

import (
	"context"
	"encoding"
	"fmt"
	"net"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	fidiba "github.com/fidiba-dev/fidiba-go"
	"github.com/redis/go-redis/v9"
)

// NewHook returns the hook to add to a client.
func NewHook() redis.Hook { return hook{} }

// NewClient is redis.NewClient with the hook added, for the options of a cluster client or a ring.
func NewClient(o *redis.Options) *redis.Client {
	c := redis.NewClient(o)
	c.AddHook(NewHook())
	return c
}

type hook struct{}

// recorded marks the context of a command that is recorded, which reaches the hook of a node's client as well.
type recorded struct{}

func captured(ctx context.Context) bool {
	return fidiba.Captured(ctx) && ctx.Value(recorded{}) == nil
}

func (hook) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) { return next(ctx, network, addr) }
}

func (hook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		// A cluster client asks this itself, now and then, with the context of whichever request it is in.
		if slots, ok := cmd.(*redis.ClusterSlotsCmd); ok {
			if fidiba.Replaying() {
				slots.SetVal([]redis.ClusterSlot{{End: 16383, Nodes: []redis.ClusterNode{{ID: "replay", Addr: "127.0.0.1:1"}}}})
				return nil
			}
			return next(ctx, cmd)
		}
		if !captured(ctx) {
			return next(ctx, cmd)
		}
		if fidiba.InReplay(ctx) {
			return replay(ctx, cmd)
		}
		call := start(ctx, cmd)
		err := next(context.WithValue(ctx, recorded{}, true), cmd)
		end(call, cmd, err)
		return err
	}
}

func (hook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		if !captured(ctx) {
			return next(ctx, cmds)
		}
		if fidiba.InReplay(ctx) {
			var first error
			for _, cmd := range cmds {
				if err := replay(ctx, cmd); err != nil && (first == nil || redis.HasErrorPrefix(err, "EXECABORT")) {
					first = err
				}
			}
			return first
		}
		calls := make([]*fidiba.Call, len(cmds))
		for i, cmd := range cmds {
			calls[i] = start(ctx, cmd)
		}
		err := next(context.WithValue(ctx, recorded{}, true), cmds)
		// The pipeline can fail and its commands not say so: Redis refused the connection (a wrong password).
		refused := err != nil && !slices.ContainsFunc(cmds, func(cmd redis.Cmder) bool { return cmd.Err() != nil })
		for i, cmd := range cmds {
			if refused {
				end(calls[i], cmd, err)
			} else {
				end(calls[i], cmd, cmd.Err())
			}
		}
		return err
	}
}

// housekeeping are commands about the connection. go-redis sends most of them itself, each time it opens one and with
// the context of whichever request it opened it for, so a replay could not match them. MULTI and EXEC only wrap
// commands that are recorded on their own.
var housekeeping = map[string]bool{
	"hello": true, "auth": true, "client": true, "select": true, "readonly": true, "readwrite": true, "asking": true,
	"multi": true, "exec": true,
}

func start(ctx context.Context, cmd redis.Cmder) *fidiba.Call {
	if housekeeping[cmd.Name()] {
		return nil
	}
	args := cmd.Args()
	if len(args) > 0 {
		args = args[1:]
	}
	out := make([]any, len(args))
	for i, a := range args {
		out[i] = argument(a)
	}
	return fidiba.StartCall(ctx, fidiba.CallStart{Kind: "cache", Target: "redis", Request: fidiba.CacheRequest{Command: cmd.Name(), Args: out}})
}

// argument is an argument as go-redis writes it, copied: the app may reuse a buffer once the command returns.
func argument(a any) any {
	switch x := a.(type) {
	case nil:
		return ""
	case []byte:
		if len(x) > fidiba.MaxArgument {
			return fidiba.TooLong
		}
		return text(string(x))
	case time.Time:
		return x.Format(time.RFC3339Nano)
	case *time.Time:
		if x == nil {
			x = &time.Time{}
		}
		return x.Format(time.RFC3339Nano)
	case time.Duration:
		return x.Nanoseconds()
	case net.IP:
		return x.String()
	case encoding.BinaryMarshaler:
		if b, err := x.MarshalBinary(); err == nil {
			return text(string(b))
		}
		return nil
	}
	v := reflect.ValueOf(a)
	if v.Kind() == reflect.Pointer && !v.IsNil() {
		return argument(v.Elem().Interface())
	}
	switch v.Kind() {
	case reflect.String:
		return text(v.String())
	case reflect.Bool:
		if v.Bool() {
			return int64(1)
		}
		return int64(0)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32,
		reflect.Uint64, reflect.Float32, reflect.Float64:
		return a
	}
	return nil // go-redis refuses it
}

func end(call *fidiba.Call, cmd redis.Cmder, err error) {
	if call == nil {
		return
	}
	if err != nil {
		call.End(nil, err)
		return
	}
	reply, size := replyOf(cmd)
	if !call.Keep(size) {
		reply = fidiba.NotKept
	}
	call.End(reply, nil)
}

// replay answers cmd from the recording.
func replay(ctx context.Context, cmd redis.Cmder) error {
	call := start(ctx, cmd)
	if call == nil {
		if cmd.Name() == "multi" {
			setVal(cmd, "OK")
		}
		return nil
	}
	if call.Outside() {
		return outside(ctx, cmd)
	}
	raw, err := call.Recorded()
	if err != nil {
		err = replyError(err)
		cmd.SetErr(err)
		return err
	}
	setReply(cmd, raw)
	return nil
}

// outside answers a command that belongs to no replayed request: there is no data, and nothing ever arrives.
func outside(ctx context.Context, cmd redis.Cmder) error {
	switch d := wait(cmd); {
	case d < 0:
		<-ctx.Done()
	case d > 0:
		// An empty answer at once would have a worker's loop spin.
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
	if err := ctx.Err(); err != nil {
		cmd.SetErr(err)
		return err
	}
	switch cmd := cmd.(type) {
	case *redis.StatusCmd:
		reply := "OK"
		switch cmd.Name() {
		case "ping":
			reply = "PONG"
		case "type":
			reply = "none"
		case "set":
			if has(cmd, "xx") || has(cmd, "get") { // the condition was not met; what was there
				cmd.SetErr(redis.Nil)
				return redis.Nil
			}
			took(cmd)
		}
		cmd.SetVal(reply)
	case *redis.BoolCmd:
		switch name := cmd.Name(); {
		case name == "setnx" || name == "set" && has(cmd, "nx"):
			took(cmd)
			cmd.SetVal(true)
		case name == "hsetnx" || name == "msetnx":
			cmd.SetVal(true)
		}
	case *redis.Cmd:
		if n := lockScript(cmd); n > 0 {
			cmd.SetVal(int64(n))
			return nil
		}
	case *redis.StringCmd:
		if cmd.Name() == "info" { // a job library reads the version as it starts
			cmd.SetVal("# Server\r\nredis_version:7.4.0\r\nredis_mode:standalone\r\nloading:0\r\n")
		}
	case *redis.TimeCmd:
		cmd.SetVal(time.Now())
	}
	if nilWhenEmpty(cmd) {
		cmd.SetErr(redis.Nil)
		return redis.Nil
	}
	return nil // the command's own empty value
}

// locks are the ones an app took outside a request, with what it set each to: SET with NX or SETNX, or a script.
var (
	locksMu sync.Mutex
	locks   = map[string]string{}
)

const maxLocks = 1000

func take(keys []string, owner string) {
	if len(locks) >= maxLocks {
		clear(locks)
	}
	for _, key := range keys {
		locks[key] = owner
	}
}

// took notes the lock a SET takes when it has NX.
func took(cmd redis.Cmder) {
	args := cmd.Args()
	if len(args) < 3 || cmd.Name() == "set" && !has(cmd, "nx") {
		return
	}
	locksMu.Lock()
	defer locksMu.Unlock()
	take([]string{sent(args[1])}, sent(args[2]))
}

// sent is an argument as the server gets it.
func sent(a any) string {
	if b, ok := a.([]byte); ok {
		return string(b)
	}
	return fmt.Sprint(a)
}

var ownerChars = regexp.MustCompile(`^[\w+/=-]{16,}$`)

// isOwner reports a value made at random to say who holds a lock.
func isOwner(s string) bool {
	digit := strings.ContainsAny(s, "0123456789")
	mixed := strings.ToLower(s) != s && strings.ToUpper(s) != s
	return ownerChars.MatchString(s) && (digit || mixed) && !isNumber(s)
}

func isNumber(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }

// lockScript is what a script of a lock library answers: how many keys it was given, which such a library reads as
// success, or 0 when it is none. It takes a lock when it is given who takes it and for how long, and gives back or keeps
// one when the app holds every key.
func lockScript(cmd redis.Cmder) int {
	args := cmd.Args()
	if name := cmd.Name(); name != "eval" && name != "evalsha" || len(args) < 3 {
		return 0
	}
	n, err := strconv.Atoi(sent(args[2]))
	if err != nil || n < 1 || n >= len(args)-3 {
		return 0
	}
	words := make([]string, 0, len(args)-3)
	for _, a := range args[3:] {
		words = append(words, sent(a))
	}
	keys, given := words[:n], words[n:]
	locksMu.Lock()
	defer locksMu.Unlock()
	held := 0
	for _, key := range keys {
		if owner, ok := locks[key]; ok && slices.Contains(given, owner) {
			held++
		}
	}
	switch {
	case held == n:
		return n
	case held > 0 || !isOwner(given[0]) || !slices.ContainsFunc(given[1:], isNumber):
		return 0
	}
	take(keys, given[0])
	return n
}

// has reports whether SET has an option.
func has(cmd redis.Cmder, option string) bool {
	args := cmd.Args()
	return len(args) > 3 && slices.ContainsFunc(args[3:], func(a any) bool { s, ok := a.(string); return ok && strings.EqualFold(s, option) })
}

// nilWhenEmpty reports whether the server answers nil, which go-redis makes the error redis.Nil, when there is nothing:
// one value, or a wait that ran out. A list, a set, a map or a number is only empty.
func nilWhenEmpty(cmd redis.Cmder) bool {
	name := cmd.Name()
	switch cmd.(type) {
	case *redis.StringCmd:
		return name != "info" && name != "xadd"
	case *redis.Cmd, *redis.XStreamSliceCmd, *redis.KeyValuesCmd, *redis.ZSliceWithKeyCmd, *redis.ZWithKeyCmd, *redis.RankWithScoreCmd:
		return true
	case *redis.StringSliceCmd:
		return timeoutLast[name] || name == "lpop" || name == "rpop"
	case *redis.IntCmd:
		return name == "zrank" || name == "zrevrank" || name == "lpos"
	case *redis.FloatCmd:
		return name == "zscore" || name == "geodist"
	}
	return false
}

var timeoutLast = map[string]bool{"blpop": true, "brpop": true, "brpoplpush": true, "blmove": true, "bzpopmin": true, "bzpopmax": true}

// wait is how long the server would hold the command with nothing to return: 0 when it does not wait, negative for
// ever.
func wait(cmd redis.Cmder) time.Duration {
	args := cmd.Args()
	unit, at := time.Second, -1
	switch name := cmd.Name(); {
	case timeoutLast[name]:
		at = len(args) - 1
	case name == "blmpop" || name == "bzmpop":
		at = 1
	case name == "xread" || name == "xreadgroup":
		for i, a := range args {
			if s, ok := a.(string); ok && strings.EqualFold(s, "block") {
				unit, at = time.Millisecond, i+1
				break
			}
		}
	}
	if at < 1 || at >= len(args) {
		return 0
	}
	n, err := strconv.ParseFloat(fmt.Sprint(args[at]), 64)
	switch {
	case err != nil:
		return 0
	case n <= 0:
		return -1
	}
	return time.Duration(n * float64(unit))
}
