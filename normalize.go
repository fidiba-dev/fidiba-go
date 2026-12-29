package fidiba

// Match keys, route templates, shapes and fingerprints (sdks/spec/algorithms.md sections 2 to 5). Regexes are ASCII
// only and use [ \t\n\r\f] for whitespace, so Go's RE2 gives the same matches as the Node and Python SDKs.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

const ws = `[ \t\n\r\f]`

var (
	sqlLiteral = regexp.MustCompile(`(\$\d+)|(\$\$[\s\S]*?\$\$)|([Ee]?'(?:[^'\\]|''|\\[\s\S])*')|(\b\d+(?:\.\d+)?\b)`)
	sqlInList  = regexp.MustCompile(`\(` + ws + `*\?(?:` + ws + `*,` + ws + `*\?)*` + ws + `*\)`)
	wsRun      = regexp.MustCompile(ws + `+`)
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	uuidAny    = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	hex16Re    = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	hex16Any   = regexp.MustCompile(`[0-9a-fA-F]{16,}`)
	digitsRe   = regexp.MustCompile(`^[0-9]+$`)
	digitsAny  = regexp.MustCompile(`[0-9]+`)
	upperWord  = regexp.MustCompile(`^[A-Z]+$`)
)

func trimWS(s string) string { return strings.Trim(s, " \t\n\r\f") }

// SQLKey is the match key of a SQL statement: literals become ?, IN lists collapse, whitespace is normalised.
func SQLKey(sql string) string {
	s := sqlLiteral.ReplaceAllStringFunc(sql, func(m string) string {
		if len(m) > 1 && m[0] == '$' && m[1] >= '0' && m[1] <= '9' {
			return m // $1 placeholders stay
		}
		return "?"
	})
	s = sqlInList.ReplaceAllString(s, "(?)")
	s = trimWS(wsRun.ReplaceAllString(s, " "))
	if strings.HasSuffix(s, ";") {
		s = trimWS(s[:len(s)-1])
	}
	return s
}

// TemplatePath replaces numeric, UUID and long hex path segments with :id.
func TemplatePath(path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		if seg != "" && (digitsRe.MatchString(seg) || uuidRe.MatchString(seg) || hex16Re.MatchString(seg)) {
			segs[i] = ":id"
		}
	}
	return strings.Join(segs, "/")
}

func hex16(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:8])
}

const bodyHashCap = 262144

func canonicalBody(body []byte) []byte {
	if len(body) == 0 {
		return nil
	}
	if len(body) > bodyHashCap {
		return body[:bodyHashCap]
	}
	first := byte(0)
	for _, c := range body {
		if c != ' ' && c != '\n' && c != '\r' && c != '\t' {
			first = c
			break
		}
	}
	if first == '{' || first == '[' || first == '"' {
		if v, err := parseJSON(body); err == nil {
			var b strings.Builder
			canonicalJSON(&b, v)
			return []byte(b.String())
		}
	}
	return body
}

// BodyHash is hex16 of the canonical body, or "-" when empty.
func BodyHash(body []byte) string {
	c := canonicalBody(body)
	if c == nil {
		return "-"
	}
	return hex16(c)
}

var defaultPorts = map[string]string{"http": "80", "https": "443", "ws": "80", "wss": "443"}

// keyURL splits a URL by text (algorithms.md 2.2): scheme, userinfo, host and the rest.
var keyURL = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*)://(?:([^/?#]*)@)?([^/?#\\]*)((?s:.*))$`)

// targetURL splits a URL as redaction does (8.2): scheme with "://", userinfo with its "@", host, then the rest up to
// "?" or "#". targetHost cuts the host as redaction does.
var targetURL = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://)((?:[^/?#]*@)?)([^/?#\\]*)([^?#]*)`)

// parseURL returns (origin, path), split by text, never with a URL library (algorithms.md 2.2), so every SDK reads
// the same host and path even where URL parsers disagree (backslashes, userinfo, dot segments, IDN hosts).
func parseURL(raw string) (string, string) {
	m := keyURL.FindStringSubmatchIndex(raw)
	if m == nil {
		return "", cutQuery(raw)
	}
	scheme := asciiLower(raw[m[2]:m[3]])
	def := defaultPorts[scheme]
	// Userinfo with a backslash may really be host\path: as in redaction (8.2) no host is read, and the text after
	// its last @ is path behind a "\", so a raw URL and its redacted form split the same way.
	if m[4] >= 0 && strings.Contains(raw[m[4]:m[5]], "\\") {
		return scheme + "://", "\\" + cutQuery(raw[m[6]:])
	}
	host := asciiLower(raw[m[6]:m[7]])
	if strings.HasSuffix(host, ":") {
		host = host[:len(host)-1]
	} else if def != "" && strings.HasSuffix(host, ":"+def) {
		host = host[:len(host)-1-len(def)]
	}
	path := cutQuery(raw[m[8]:m[9]])
	if path == "" && def != "" {
		path = "/"
	}
	return scheme + "://" + host, path
}

func cutQuery(s string) string {
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		return s[:i]
	}
	return s
}

// canonicalSegment gives a path segment one spelling (algorithms.md 2.2): each %XX decoded to its byte and every
// other byte kept, then every byte outside A-Za-z0-9-._~ written as upper-case %XX.
func canonicalSegment(seg string) string {
	plain := true
	for i := 0; i < len(seg) && plain; i++ {
		c := seg[i]
		plain = c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '-' || c == '.' || c == '_' || c == '~'
	}
	if plain {
		return seg
	}
	var b strings.Builder
	const hexd = "0123456789ABCDEF"
	put := func(c byte) {
		if c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			return
		}
		b.WriteByte('%')
		b.WriteByte(hexd[c>>4])
		b.WriteByte(hexd[c&15])
	}
	for i := 0; i < len(seg); i++ {
		if seg[i] == '%' && i+2 < len(seg) && isHex(seg[i+1]) && isHex(seg[i+2]) {
			v, _ := strconv.ParseUint(seg[i+1:i+3], 16, 8)
			put(byte(v))
			i += 2
			continue
		}
		put(seg[i])
	}
	return b.String()
}

// keyPath is the path part of an HTTP key or shape key: canonical segments, then the id template.
func keyPath(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		segs[i] = canonicalSegment(s)
	}
	return TemplatePath(strings.Join(segs, "/"))
}

// HTTPKey is the match key of an outbound HTTP call.
func HTTPKey(method, rawURL string, body []byte) string {
	origin, path := parseURL(rawURL)
	return strings.ToUpper(method) + " " + origin + keyPath(path) + " " + BodyHash(body)
}

// HTTPShapeKey is the fingerprint key of an outbound HTTP call (no body hash).
func HTTPShapeKey(method, rawURL string) string {
	origin, path := parseURL(rawURL)
	return strings.ToUpper(method) + " " + origin + keyPath(path)
}

func argString(a any) string {
	switch x := a.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case json.Number:
		return string(x)
	case float64:
		return jsNumber(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	default:
		return jsonString(x)
	}
}

// CacheKey is the match key of a cache command.
func CacheKey(command string, args []any) string {
	cmd := strings.ToUpper(command)
	if len(args) == 0 {
		return cmd
	}
	s := argString(args[0])
	s = uuidAny.ReplaceAllString(s, "?")
	s = hex16Any.ReplaceAllString(s, "?")
	s = digitsAny.ReplaceAllString(s, "?")
	return cmd + " " + s
}

// CacheShapeKey is the fingerprint key of a cache command: command plus key prefix up to the first colon.
func CacheShapeKey(command string, args []any) string {
	cmd := strings.ToUpper(command)
	if len(args) == 0 {
		return cmd
	}
	s := argString(args[0])
	if i := strings.Index(s, ":"); i >= 0 {
		return cmd + " " + s[:i+1]
	}
	return cmd + " ?"
}

var (
	djangoGroup = regexp.MustCompile(`\(\?P<([^>]+)>[^)]*\)`)
	converter   = regexp.MustCompile(`<(?:[^:<>]+:)?([^<>]+)>`)
	braces      = regexp.MustCompile(`\{([^}:]+)(?::[^}]*)?\}`)
)

// CanonicalRoute turns a framework route into /users/:id form (algorithms.md 3).
func CanonicalRoute(route string) string {
	r := strings.TrimSpace(route)
	if sp := strings.Index(r, " "); sp > 0 && upperWord.MatchString(r[:sp]) {
		r = strings.TrimSpace(r[sp+1:])
	}
	if !strings.HasPrefix(r, "/") && !strings.HasPrefix(r, "^") {
		if slash := strings.Index(r, "/"); slash > 0 {
			r = r[slash:]
		}
	}
	if strings.HasPrefix(r, "^") {
		r = strings.TrimSuffix(r[1:], "$")
		r = djangoGroup.ReplaceAllString(r, ":$1")
		if !strings.HasPrefix(r, "/") {
			r = "/" + r
		}
	}
	r = converter.ReplaceAllString(r, ":$1")
	r = djangoGroup.ReplaceAllString(r, ":$1")
	return braces.ReplaceAllStringFunc(r, func(m string) string {
		name := braces.FindStringSubmatch(m)[1]
		return ":" + strings.TrimSuffix(name, "...")
	})
}

func shape(v any) string {
	switch x := v.(type) {
	case nil:
		return "z"
	case bool:
		if x {
			return "t"
		}
		return "f"
	case json.Number, float64, int, int64:
		return "n"
	case string:
		return "s"
	case []any:
		if len(x) == 0 {
			return "[]"
		}
		return "[" + shape(x[0]) + "]"
	case *Object:
		keys := append([]string(nil), x.Keys...)
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = k + ":" + shape(x.Vals[k])
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	return "z"
}

func mediaType(ct string) string {
	if ct == "" {
		return ""
	}
	mt, _, _ := strings.Cut(ct, ";")
	return strings.ToLower(strings.TrimSpace(mt))
}

func isJSONType(mt string) bool { return mt == "application/json" || strings.HasSuffix(mt, "+json") }

// BodyShape is the shape of a JSON body, or ct:<media type> for anything else.
func BodyShape(body []byte, contentType string) string {
	if len(body) == 0 {
		return "-"
	}
	mt := mediaType(contentType)
	if isJSONType(mt) && len(body) <= 65536 {
		v, err := parseJSON(body)
		if err != nil {
			return "ct:" + mt
		}
		return shape(v)
	}
	if mt == "" {
		mt = "unknown"
	}
	return "ct:" + mt
}

var badPercent = regexp.MustCompile(`%([^0-9A-Fa-f]|[0-9A-Fa-f][^0-9A-Fa-f]|[0-9A-Fa-f]?$)`)

// strictUnquote percent-decodes s; ok is false for malformed escapes or invalid UTF-8.
func strictUnquote(s string) (string, bool) {
	if badPercent.MatchString(s) {
		return "", false
	}
	d, err := url.PathUnescape(s)
	if err != nil || !utf8.ValidString(d) {
		return "", false
	}
	return d, true
}

// QueryShape is the sorted, de-duplicated parameter names of a URL's query.
func QueryShape(rawURL string) string {
	q := strings.Index(rawURL, "?")
	if q < 0 {
		return "-"
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(rawURL[q+1:], "&") {
		if part == "" {
			continue
		}
		name, _, _ := strings.Cut(part, "=")
		if dec, ok := strictUnquote(strings.ReplaceAll(name, "+", " ")); ok {
			name = dec
		}
		seen[name] = true
	}
	if len(seen) == 0 {
		return "-"
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	return strings.Join(names, "&")
}

func statusClass(status int) string {
	if status == 0 {
		return "err"
	}
	return strconv.Itoa(status/100) + "xx"
}

var fpKinds = map[string]bool{"sql": true, "cache": true, "http_out": true, "grpc_out": true, "message": true}

type fpEffect struct{ kind, shapeKey string }

// fingerprint (algorithms.md 5).
func fingerprint(method, route, rawURL string, body []byte, contentType string, status int, effects []fpEffect, failureKind string, frames []string) string {
	keys := []string{}
	for _, e := range effects {
		if fpKinds[e.kind] {
			keys = append(keys, e.shapeKey)
		}
	}
	fail := ""
	if failureKind != "" {
		if len(frames) > 3 {
			frames = frames[:3]
		}
		fail = failureKind + ":" + strings.Join(frames, ">")
	}
	lines := []string{strings.ToUpper(method), route, QueryShape(rawURL), BodyShape(body, contentType), statusClass(status), strings.Join(keys, "|"), fail}
	return hex16([]byte(strings.Join(lines, "\n")))
}

var globCache sync.Map

// globMatch: * within a segment, ** across segments.
func globMatch(glob, path string) bool {
	if re, ok := globCache.Load(glob); ok {
		return re.(*regexp.Regexp).MatchString(path)
	}
	var b strings.Builder
	b.WriteString("^")
	rs := []rune(glob)
	for i := 0; i < len(rs); i++ {
		if rs[i] == '*' {
			if i+1 < len(rs) && rs[i+1] == '*' {
				b.WriteString(".*")
				i++
			} else {
				b.WriteString("[^/]*")
			}
		} else {
			b.WriteString(regexp.QuoteMeta(string(rs[i])))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	globCache.Store(glob, re)
	return re.MatchString(path)
}

// targetHost is a dependency's host as every plugin and SDK reads it (algorithms.md 2.2), so targets agree. Unlike
// Node's targetHost and Python's target_host (raw), it cuts the host like their dependencyTarget/dependency_target.
func targetHost(rawURL string) string {
	// The host is cut where redaction cuts it (8.2): at a secret that starts in the host and runs past its end, or
	// that sits in a host with a space or control character, so a token in a malformed host never reaches ingest.
	if m := targetURL.FindStringSubmatch(rawURL); m != nil && !strings.Contains(m[2], `\`) {
		if cut := secretCut(m[3], m[4]); cut >= 0 {
			rawURL = m[1] + m[3][:cut]
		}
	}
	origin, _ := parseURL(rawURL)
	if i := strings.Index(origin, "://"); i >= 0 {
		return origin[i+3:]
	}
	return origin
}
