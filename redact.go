package fidiba

// Redactor (design component 5; sdks/spec/algorithms.md section 8). Always on, fail-closed.

import (
	"bytes"
	"cmp"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
)

// AlgorithmsVersion is the version of sdks/spec/algorithms.md this SDK applies.
const AlgorithmsVersion = 7

var secretHeaders = toSet("authorization proxy-authorization cookie set-cookie x-api-key x-auth-token x-csrf-token x-xsrf-token")

// ipHeaders hold client IP lists: each comma-separated element is an ip pseudonym (algorithms.md 8.4).
var ipHeaders = toSet("x-forwarded-for x-real-ip x-client-ip cf-connecting-ip true-client-ip fastly-client-ip")

// hashHeader is a header holding a hash of the body, which could be checked against guesses of what it says, and which no
// longer fits a body that was redacted: it is left out (8.4).
// etagHeaders hold entity tags, which most servers make from the body. versionTag is what one can be that is no hash: the
// number of a version.
var (
	hashHeader  = regexp.MustCompile(`^(?:(?:content-|repr-)?digest|x-goog-hash)$|(?:^|-)(?:(?:md5|sha(?:1|224|256|384|512))(?:sum)?|crc32c?|crc64(?:nvme)?|checksum)$`)
	etagHeaders = toSet("etag if-match if-none-match if-range")
	versionTag  = regexp.MustCompile(`^[vV]?[0-9]{1,8}$`)
	httpDate    = regexp.MustCompile(`^[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9:]{8} GMT$`)
)

// userHeaders are headers in which a proxy says who signed in.
var userHeaders = toSet(`
	x-forwarded-user x-forwarded-preferred-username x-forwarded-login x-remote-user remote-user x-auth-request-user
	x-auth-request-preferred-username x-webauth-user x-webauth-name x-authenticated-user x-authenticated-userid x-goog-authenticated-user-id
	x-ms-client-principal-name x-ms-client-principal-id`)

// urlHeaders hold URLs and are redacted as URLs (8.2).
var urlHeaders = toSet("location content-location referer origin")

const (
	// patternMaxCodePoints: longer strings are not run through customer patterns; they are replaced whole (8.6a).
	patternMaxCodePoints = 4096
	// embeddedJSONMax: string leaves that look like JSON up to this many bytes are redacted structurally (8.2).
	embeddedJSONMax = 65536
)

func toSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

// secretPattern finds one kind of secret. Every match holds one of needles, which nearly no text does. One in small letters
// that starts with "~" is looked for in any case.
type secretPattern struct {
	name    string
	needles []string
	re      *regexp.Regexp
	is      func(s string, from, to int) bool // whether a match of re is one, when that is not enough
}

var secretPatterns = []secretPattern{
	{"private_key", []string{"-----BEGIN "}, regexp.MustCompile(`-----BEGIN [A-Z ]{0,24}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z ]{0,24}PRIVATE KEY(?: BLOCK)?-----|\z)`), nil},
	{"connection_string", []string{"://"}, regexp.MustCompile(`\b(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^ \t\n\r\f"'<>]+`), nil},
	{"jwt", []string{"eyJ"}, regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`), nil},
	{"bearer_token", []string{"~bearer"}, regexp.MustCompile(`\b[Bb][Ee][Aa][Rr][Ee][Rr][ \t]+[A-Za-z0-9._~+/=-]{8,}`), nil},
	{"aws_key", []string{"AKIA", "ASIA"}, regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), nil},
	{"google_api_key", []string{"AIza"}, regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`), nil},
	{"github_token", []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}, regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}\b|github_pat_[A-Za-z0-9_]{36,})`), nil},
	{"stripe_key", []string{"k_live_", "k_test_", "_secret_"}, regexp.MustCompile(`\b(?:[sr]k_(?:live|test)_[A-Za-z0-9]{10,}\b|ek_(?:live|test)_[A-Za-z0-9_]{10,}|(?:pi|seti)_[A-Za-z0-9]{10,}_secret_[A-Za-z0-9]{10,})`), nil},
	{"slack_token", []string{"xox", "xapp-"}, regexp.MustCompile(`\b(?:xox[abprs]|xapp-[0-9])-[A-Za-z0-9-]{10,}`), nil},
	{"api_key", []string{"sk-"}, regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`), nil},
	{"sendgrid_key", []string{"SG."}, regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,64}`), nil},
	{"npm_token", []string{"npm_"}, regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36,}`), nil},
	{"gitlab_token", strings.Fields("glpat- gloas- gldt- glrt- glrtr- glcbt- glptt- glft- glimt- glagent- glwt- glsoat- glffct-"), regexp.MustCompile(`\bgl(?:pat|oas|dt|rtr?|cbt|ptt|ft|imt|agent|wt|soat|ffct)-[A-Za-z0-9_-]{20,}`), nil},
	{"huggingface_token", []string{"hf_"}, regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}`), nil},
	{"fidiba_key", strings.Fields("fdb_ fdr_ fdc_ fdd_ fdi_"), regexp.MustCompile(`\bfd(?:b_(?:ing|live|test)|r|c|d|i)_[a-z2-7]{32}\b`), nil},
	{"webhook_secret", []string{"whsec_"}, regexp.MustCompile(`\bwhsec_[A-Za-z0-9+/=_-]{16,}`), nil},
	{"webhook_url", strings.Fields("services/T workflows/T triggers/T webhooks/ webhook/ webhookb2/ hooks/catch/"), regexp.MustCompile(`\b(?:services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}|(?:workflows|triggers)/T[A-Z0-9]{6,}/[A-Z0-9]{6,}(?:/[0-9]{6,})?/[A-Za-z0-9]{16,}` +
		`|webhooks/[0-9]{15,20}/[A-Za-z0-9_-]{40,}|webhook(?:b2)?/[0-9a-f-]{36}@[0-9a-f-]{36}/IncomingWebhook/[A-Za-z0-9]{16,}(?:/[A-Za-z0-9_-]{1,64}){0,2}` +
		`|hooks/catch/[0-9]{4,}/[A-Za-z0-9]{5,})`), nil},
	{"telegram_token", []string{":AA"}, regexp.MustCompile(`\b(?:bot)?[0-9]{8,10}:AA[A-Za-z0-9_-]{33}`), nil},
	{"access_token", strings.Fields(`shpat_ shpca_ shppa_ shpss_ shpua_ doo_v1_ dop_v1_ dor_v1_ pypi-AgE key- sq0 EAA SK ATATT ATCTT ATBB secret_ ntn_ lin_api_
		sbp_ hvs. figd_ glsa_ sntrys_ sntryu_ PMAK- NRAK- gsk_ r8_ xai- dckr_ ya29. GOCSPX- glc_ dapi`), regexp.MustCompile(`\b(?:shp(?:at|ca|pa|ss|ua)_[A-Fa-f0-9]{32}|do[opr]_v1_[a-f0-9]{64}|pypi-AgE[A-Za-z0-9_-]{50,}|(?:key|pubkey)-[0-9a-f]{32}\b` +
		`|sq0[a-z]{3}-[A-Za-z0-9_-]{22,}|EAAA[B-Za-z0-9_-][A-Za-z0-9_-]{59}|EAA[A-Z][A-Za-z0-9]{90,}|SK[0-9a-f]{32}\b|AT(?:ATT|CTT|BB)[A-Za-z0-9_=-]{28,}|secret_[A-Za-z0-9]{43}\b` +
		`|ntn_[A-Za-z0-9]{40,}|lin_api_[A-Za-z0-9]{32,}|sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_-]{20,}|hvs\.[A-Za-z0-9_-]{24,}|figd_[A-Za-z0-9_-]{40,}` +
		`|glsa_[A-Za-z0-9_]{32,}|sntry[su]_[A-Za-z0-9+/=_-]{40,}|PMAK-[a-f0-9]{24}-[a-f0-9]{34}|NRAK-[A-Z0-9]{27}|gsk_[A-Za-z0-9]{40,}|r8_[A-Za-z0-9]{37,}` +
		`|xai-[A-Za-z0-9]{40,}|dckr_[op]at_[A-Za-z0-9_-]{20,}|ya29\.[A-Za-z0-9_-]{20,}|GOCSPX-[A-Za-z0-9_-]{20,}|glc_[A-Za-z0-9+/=]{32,}|dapi[0-9a-f]{32})`), func(s string, from, _ int) bool {
		return byteAt(s, from-1) != '-' || !strings.HasPrefix(s[from:], "key-") && !strings.HasPrefix(s[from:], "pubkey-") // "cache-key-d41d8c…"
	}},
	// "Basic dXNlcjpwYXNz": base64 of a user name and a password with a ":" between. A word in base64's letters is none
	// ("Basic Overview" has a ":" in it, but is no text in UTF-8), nor is a number, whose pseudonym can read as one: "Basic +14155550132".
	{"basic_auth", []string{"~basic "}, regexp.MustCompile(`\b[Bb][Aa][Ss][Ii][Cc] +[A-Za-z0-9+/]{6,}={0,2}`), func(s string, from, to int) bool {
		pair, utf8Text := basicText(s[from:to])
		return utf8Text && strings.Contains(pair, ":") && !unprinted(pair) && strings.Trim(s[from+len("basic "):to], " +/=0123456789") != ""
	}},
}

// secretNeedle is a needle of the pattern that bit stands for, and where in it the character is by which secretNeedles has it.
type secretNeedle struct {
	text string
	at   int
	fold bool
	bit  uint32
}

// secretNeedles are the needles of all secretPatterns, each by a character of it that few texts have, so that a text is read
// once for all of them.
var secretNeedles = func() (table [128][]secretNeedle) {
	for i, p := range secretPatterns {
		for _, text := range p.needles {
			text, fold := strings.CutPrefix(text, "~")
			at := strings.IndexAny(text, "_-/.: ")
			if at < 0 {
				at = max(0, strings.IndexAny(text, "KJzxTBqEpb"))
			}
			n := secretNeedle{text, at, fold, 1 << i}
			table[text[at]] = append(table[text[at]], n)
			if fold && isLower(text[at]) {
				table[text[at]-'a'+'A'] = append(table[text[at]-'a'+'A'], n)
			}
		}
	}
	return table
}()

// likelySecrets is the bits of the secretPatterns that can match s: those with a needle in it. It costs far less than the
// patterns.
func likelySecrets(s string) (bits uint32) {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			continue
		}
		for _, n := range secretNeedles[s[i]] {
			from := i - n.at
			if from < 0 || len(s)-from < len(n.text) {
				continue
			}
			if text := s[from : from+len(n.text)]; text == n.text || n.fold && asciiEqualFold(text, n.text) {
				bits |= n.bit
			}
		}
	}
	return bits
}

const (
	// valueFirst is the first group of those in fieldMessage that have the value before the name.
	valueFirst = 9
	// keyColumnsMax is how many columns of a key are read: Postgres has at most as many in an index. A sender could write
	// more, and each is tried on the value.
	keyColumnsMax = 32
)

var (
	// fieldMessage is what a database or a validator says about one field, by its name (8.2): Postgres (or several, of a
	// key), Mongoose and Joi, whose quotes have a "\" in a body that quotes it.
	fieldMessage = regexp.MustCompile(strings.Join([]string{
		`[Kk]ey \(((?:[^()]|\((?:[^()]|\([^()]*\))*\))+)\)=\(((?:[^()]|\([^()]*\))*)\)`,
		"[Pp]ath `([^`]{1,64})` (?:\\(|with value )`([^`]*)`",
		"Path `([^`]{1,64})` (?:is invalid )?\\(([^`]*?)\\)(?:\\.| is )",
		`"([^"\\]{1,64})\\?" with value \\?"([^"]*?)\\?"`,
		"`([^`]*)` is not a valid enum value for path `([^`]{1,64})`",
		`failed for value \\?"([^"]*?)\\?"(?: \(type [^()"]{1,64}\))? at path \\?"([^"\\]{1,64})`,
	}, "|"))
	// keyColumn is a column of a key, which can stand in a function and have a cast: lower(email::text).
	keyColumn    = regexp.MustCompile(`^ ?(?:[\w.]{0,64}\(){0,2}(?:\\?")?([^():"\\]{1,64})(?:\\?")?(?:\)|::[a-z ]{1,32}){0,4}$`)
	mayNameField = regexp.MustCompile("[Kk]ey \\(|[Pp]ath `|\" with value \\\\?\"|failed for value ")
	enumish      = regexp.MustCompile(`^[a-z0-9_.:-]{1,32}$`)
	numericRe    = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)
	urlHead      = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://)(?:[^/?#]*@)?([^/?#\\]*)`)
)

// macRe is a value whose letters are hexadecimal digits, and stay so, as those of a UUID do.
var macRe = regexp.MustCompile(`^[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}$`)

const b32 = "abcdefghijklmnopqrstuvwxyz234567"

// dateTag is what the SDKs write under "$date". A client can send anything else there, and under "$b64".
var dateTag = regexp.MustCompile(`^(?:[+-][0-9]{6}|[0-9]{4})-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z?)?$`)

var base64Text = regexp.MustCompile(`^[A-Za-z0-9+/]*={0,2}$`)

func isBase64(v string) bool {
	return base64Text.MatchString(v) && len(strings.TrimRight(v, "="))%4 != 1 // or without its padding
}

var tags = map[string]bool{"$b64": true, "$date": true, "$bigint": true, "$dec": true}

// jsString is String(v) as the reference SDK writes it, so pseudonym inputs match.
func jsString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return canonicalNumber(x)
	default:
		return argString(x)
	}
}

func isTag(o *Object) bool {
	if len(o.Keys) != 1 || !tags[o.Keys[0]] {
		return false
	}
	switch o.Vals[o.Keys[0]].(type) {
	case string:
		return true
	case nil:
		return o.Keys[0] == "$date"
	}
	return false
}

// encodeURIComponent as JavaScript writes it.
func encodeURIComponent(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte("0123456789ABCDEF"[c>>4])
			b.WriteByte("0123456789ABCDEF"[c&15])
		}
	}
	return b.String()
}

// Policy adds to the default redaction rules; it can never turn them off.
type Policy struct {
	Version string
	// Fields: "$.a.b", "$.a[*].b", "column:x" (pseudonymised as text), "header:x", "query:x" (secrets).
	Fields []string
	// Keep lists names that skip PII rules (never secret rules). Local options only.
	Keep []string
	// Patterns are customer patterns (algorithms.md 8.6a). Any invalid one drops bodies and SQL results.
	Patterns []string
	// Names also looks for people's names in free text (algorithms.md 8.2a). Off by default: common names only.
	Names bool
}

// Redactor applies algorithms.md section 8. Safe for concurrent use.
type Redactor struct {
	*rules
	// While a request is read: its secret values, each with its marker (8.9). foundWhole are those that are looked for
	// only as a whole text: any value of a field that is a secret by its name.
	found, foundWhole map[string]string
	carried           *strings.Replacer // replaces the secret values this exchange's request carries (8.9)
	carriedWhole      map[string]string
	// carriedPaths are those with a "/", which can span segments of a URL path, each with its marker, encoded.
	carriedPaths [][2]string
}

// rules is what every exchange's redactor shares: the policy and the caches.
type rules struct {
	PolicyVersion      string
	key                []byte
	pseudonymize       bool
	masking            bool
	namesRecorded      bool // replay: the recordings were made with names on, so keys are masked as they were (2.5)
	policy             Policy
	maskOnce           sync.Once
	mask               *Redactor
	jsonPaths          [][]string
	extraColumns       map[string]bool
	extraSecretHeaders map[string]bool
	extraSecretQuery   map[string]bool
	keep               map[string]bool
	patterns           [][]patToken
	PatternsInvalid    bool

	mu    sync.Mutex
	cache map[[2]string]string
}

// NewRedactor builds a redactor. pseudonymize is false only in replay mode (inputs are already pseudonymised).
func NewRedactor(key []byte, p Policy, pseudonymize bool) *Redactor {
	r := &Redactor{rules: &rules{
		PolicyVersion: "default-v1", key: append([]byte(nil), key...), pseudonymize: pseudonymize, policy: p,
		extraColumns: map[string]bool{}, extraSecretHeaders: map[string]bool{}, extraSecretQuery: map[string]bool{},
		keep: map[string]bool{}, cache: map[[2]string]string{},
	}}
	if p.Names {
		r.PolicyVersion += "+names"
	}
	if p.Version != "" {
		r.PolicyVersion += "+" + p.Version
	}
	for _, f := range p.Fields {
		switch {
		case strings.HasPrefix(f, "$."):
			r.jsonPaths = append(r.jsonPaths, strings.Split(strings.ReplaceAll(f[2:], "[*]", ".*"), "."))
		case strings.HasPrefix(f, "column:"):
			r.extraColumns[normName(f[7:])] = true
		case strings.HasPrefix(f, "header:"):
			r.extraSecretHeaders[asciiLower(f[7:])] = true
		case strings.HasPrefix(f, "query:"):
			r.extraSecretQuery[f[6:]] = true
		}
	}
	for _, k := range p.Keep {
		r.keep[normName(k)] = true
	}
	if len(p.Patterns) > 0 {
		if c, ok := compilePatterns(p.Patterns); ok {
			r.patterns = c
		} else {
			r.PatternsInvalid = true
		}
	}
	return r
}

// SensitiveColumn reports whether a database column's name marks it as a
// secret or personal data: the default name rules plus the policy's
// "column:" fields. Keep is ignored: callers outside request capture (the
// column statistics job) must not weaken the rules.
func (r *Redactor) SensitiveColumn(name string) bool {
	f := fieldOf(name)
	return isSecretName(name) || f.kind != "" || r.extraColumns[f.norm]
}

// NewMasker returns a redactor that replaces every detected value with a
// constant marker ([pii:<kind>], [secret:<name>]) instead of a pseudonym:
// for text people read, such as incident alerts, where a realistic fake
// value would be mistaken for real data and would not group.
func NewMasker(p Policy) *Redactor {
	return NewRedactor(make([]byte, 32), p, false).masker()
}

// masker is the match-key masker (algorithms.md 2.5): the same rules and customer fields, but every PII value
// becomes "[pii:<kind>]", so a key is the same whether the request carried raw values or their pseudonyms.
func (r *Redactor) masker() *Redactor {
	if r.masking {
		return r
	}
	r.maskOnce.Do(func() {
		m := NewRedactor(make([]byte, 32), r.policy, false)
		m.masking = true
		m.namesRecorded = r.namesRecorded
		r.mask = m
	})
	return r.mask
}

const (
	streamInputMax = 1024
	cachedMax      = 1024 // the longest text the caches hold: they are bounded by their number of entries
	carriedMax     = 32
	// carriedWholeMax: as many values are looked for whole, which costs one lookup however many there are.
	carriedWholeMax = 256
	secretNameMax   = 55 // the longest name a marker holds
)

// carrying is the redactor for the rest of an exchange (8.9): this one, also replacing the secrets that redactRequest
// came across. It is this same redactor when there were none.
func (r *Redactor) carrying(redactRequest func(*Redactor)) *Redactor {
	out := &Redactor{rules: r.rules, found: map[string]string{}, foundWhole: map[string]string{}}
	redactRequest(out)
	if len(out.found) == 0 && len(out.foundWhole) == 0 {
		return r
	}
	longest := func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) }
	cookie := func(v string) int {
		if out.found[v] == "[secret:cookie]" {
			return 1
		}
		return 0
	}
	// Of too many, cookies go first: most say nothing.
	vals := slices.SortedFunc(maps.Keys(out.found), func(a, b string) int { return cmp.Or(cookie(a)-cookie(b), longest(a, b)) })
	vals = vals[:min(len(vals), carriedMax)]
	slices.SortFunc(vals, longest)
	var pairs []string
	for _, v := range vals {
		pairs = append(pairs, v, out.found[v])
		if strings.Contains(v, "/") {
			out.carriedPaths = append(out.carriedPaths, [2]string{v, encodeURIComponent(out.found[v])})
		}
	}
	// One pass, trying the values in this order at each place: a marker, which holds a name the sender chose, is never
	// read again.
	if len(pairs) > 0 {
		out.carried = strings.NewReplacer(pairs...)
	}
	out.carriedWhole = map[string]string{}
	whole := slices.SortedFunc(maps.Keys(out.foundWhole), longest)
	for _, v := range whole[:min(len(whole), carriedWholeMax)] {
		out.carriedWhole[v] = out.foundWhole[v]
	}
	out.found, out.foundWhole = nil, nil
	return out
}

// isSecretHeader reports whether a name before a ":" in text marks a secret (8.2): what 8.4 replaces, and is no word of
// prose.
func (r *Redactor) isSecretHeader(name string) bool {
	n := asciiLower(name)
	return secretHeaders[n] || r.extraSecretHeaders[n] || hyphenated.MatchString(n) && isSecretName(n)
}

// carriedInPath replaces the carried secrets that span "/" of a URL path, found as it decodes. A segment's own are left
// to its scan.
func (r *Redactor) carriedInPath(path string) string {
	var d *decoded // again only after a replacement
	for _, c := range r.carriedPaths {
		if d == nil {
			d = lenientDecodeMap(path)
		}
		var found []replacement
		for i := 0; ; {
			at := strings.Index(d.text[i:], c[0])
			if at < 0 {
				break
			}
			from, to := d.rawAt(i+at), d.rawAt(i+at+len(c[0]))
			if strings.Contains(path[from:to], "/") {
				found = append(found, replacement{from, to, c[1]})
			}
			i += at + len(c[0])
		}
		if len(found) > 0 {
			path, d = splice(path, found), nil
		}
	}
	return path
}

// carry notes a secret of the request. name is the field it is all of, so that a text equal to it is one too, or "".
func (r *Redactor) carry(value any, marker, name string) {
	if r.found == nil {
		return
	}
	note := func(to map[string]string, v string) {
		if had, ok := to[v]; !ok || marker < had {
			to[v] = marker
		}
	}
	one := func(v any) {
		s, ok := v.(string)
		if !ok || strings.HasPrefix(s, "[secret:") {
			return
		}
		if unguessable(s) {
			note(r.found, s)
		}
		if name != "" && hidesEqual(name, s) {
			note(r.foundWhole, s)
		}
	}
	switch x := value.(type) {
	case []any:
		for _, v := range x {
			one(v)
		}
	case *Object:
		for _, v := range x.Vals {
			one(v)
		}
	default:
		one(value)
	}
}

var plainWord = regexp.MustCompile(`^(?:[a-z_-]+|[A-Z_-]+|[A-Z][a-z]+)$`)

// hidesEqual reports whether a secret's value is looked for elsewhere in its exchange, as a whole text (8.9). Not a word
// under a name that says little by itself: {"session": "active"} and "?code=active" would hide every "active". Nor
// "password" itself, which is also a field's name and a grant type.
func hidesEqual(name, v string) bool {
	if n := utf8.RuneCountInString(v); n < 6 || n > 4096 || isProse(v) {
		return false
	}
	f := fieldOf(name)
	return !((f.weak || f.secret == "" || f.byValue != "") && plainWord.MatchString(v))
}

var (
	afterWord  = regexp.MustCompile(`(?s)^([A-Za-z][A-Za-z0-9-]*) +(.+)$`)
	hyphenated = regexp.MustCompile(`^[a-z0-9_]*-[a-z0-9_-]*$`)
	basicAuth  = regexp.MustCompile(`^[Bb][Aa][Ss][Ii][Cc] +([A-Za-z0-9+/]+)={0,2}$`)
)

// basicText is what the base64 of "Basic dXNlcjpw" says, and whether it says it in UTF-8 and not in Latin-1.
func basicText(value string) (text string, utf8Text bool) {
	m := basicAuth.FindStringSubmatch(strings.Trim(value, " \t"))
	if m == nil {
		return "", false
	}
	pair, err := base64.RawStdEncoding.DecodeString(m[1])
	if err != nil {
		return "", false
	}
	if utf8.Valid(pair) {
		return string(pair), true
	}
	latin1 := make([]rune, len(pair))
	for i, c := range pair {
		latin1[i] = rune(c)
	}
	return string(latin1), false
}

// basicPair is the user name and the password of "Basic dXNlcjpw".
func basicPair(value string) (user, password string, ok bool) {
	text, _ := basicText(value)
	if unprinted(text) { // a word in the letters of base64 reads as random bytes
		return "", "", false
	}
	return strings.Cut(text, ":")
}

// headerSecrets is the credentials in one value of a secret header (8.9): the value itself, and what an app would take
// out of it.
func headerSecrets(name, value string) []string {
	value = strings.Trim(value, " \t")
	out := []string{value}
	if m := afterWord.FindStringSubmatch(value); m != nil {
		out = append(out, m[2])
		if user, password, ok := basicPair(value); ok {
			out = append(out, user, password)
		}
	}
	if name == "cookie" {
		for _, part := range strings.Split(value, ";") {
			cookie, v, ok := strings.Cut(strings.Trim(part, " \t"), "=")
			if !ok || cookie == "" {
				continue
			}
			v = unquoted(v)
			d := lenientDecode(v)
			out = append(out, v, d)
			if dot := strings.LastIndexByte(d, '.'); strings.HasPrefix(d, "s:") && dot > 2 {
				out = append(out, d[2:dot])
			}
		}
	}
	return out
}

// unquoted is a cookie's value without its quotes.
func unquoted(v string) string {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	return v
}

func (r *Redactor) stream(kind, v string, n int) []byte {
	if len(v) > streamInputMax {
		// Hashed once: a text pseudonym is as long as its text, so hashing it for each 32 bytes would take minutes.
		m := hmac.New(sha256.New, r.key)
		m.Write([]byte(kind + "|" + v))
		v = hex.EncodeToString(m.Sum(nil))
	}
	out := make([]byte, 0, n+32)
	for i := 0; len(out) < n; i++ {
		m := hmac.New(sha256.New, r.key)
		m.Write([]byte(strconv.Itoa(i) + "|" + kind + "|" + v))
		out = m.Sum(out)
	}
	return out[:n]
}

// Pseudonym returns the consistent pseudonym of value for a PII kind (algorithms.md 8.5).
func (r *Redactor) Pseudonym(kind, value string) string {
	if value == "" {
		return "" // nothing to hide, and an app asks whether there is a value
	}
	if r.masking {
		return "[pii:" + kind + "]"
	}
	if !r.pseudonymize {
		return value
	}
	ck := [2]string{kind, value}
	r.mu.Lock()
	hit, ok := r.cache[ck]
	r.mu.Unlock()
	if ok {
		return hit
	}
	out := r.compute(kind, value)
	if len(value) > cachedMax {
		return out
	}
	ck[1] = strings.Clone(value) // a piece of a body would keep all of the body in memory
	r.mu.Lock()
	if len(r.cache) > 4096 {
		r.cache = map[[2]string]string{}
	}
	r.cache[ck] = out
	r.mu.Unlock()
	return out
}

// hmacNorm is the HMAC input for email and text pseudonyms (algorithms.md 8.5, v2):
// trim [ \t\n\r\f], lower-case ASCII letters only.
func hmacNorm(v string) string {
	return asciiLower(strings.Trim(v, " \t\n\r\f"))
}

// asciiLower lower-cases ASCII A-Z only, the same in every SDK (Unicode
// lower-casing differs between languages). Invalid UTF-8 becomes U+FFFD, as
// strings.ToLower did.
func asciiLower(v string) string {
	return strings.Map(func(c rune) rune {
		if c >= 'A' && c <= 'Z' {
			return c + 32
		}
		return c
	}, v)
}

// streamOf is the stream of a kind, for the pseudonyms that keep a value's form.
func (r *Redactor) streamOf(kind string) streamFunc {
	return func(v string, n int) []byte { return r.stream(kind, v, n) }
}

func (r *Redactor) compute(kind, value string) string {
	stream, numbers := r.streamOf(kind), r.streamOf("number")
	var out string
	var ok bool
	switch kind {
	case "email":
		var sb strings.Builder
		address, encoded := decodedEmail(value)
		for _, x := range r.stream("email", hmacNorm(address), 8) {
			sb.WriteByte(b32[x%32])
		}
		if encoded {
			return sb.String() + "%40example.net"
		}
		return sb.String() + "@example.net"
	case "phone", "ssn", "card":
		// These replace ASCII digits only, so a value with letters or other digits is no such number and is masked as text.
		if strings.ContainsFunc(value, func(c rune) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || isForeign(c) }) {
			return r.textPseudonym(value)
		}
		switch kind {
		case "phone":
			return pseudonymPhone(value, stream)
		case "card":
			return pseudonymCard(value, stream)
		}
		return pseudonymDigits(value, stream, numbers)
	case "date":
		out, ok = pseudonymDate(value, stream)
	case "month":
		out, ok = pseudonymMonth(value, r.streamOf("date"))
	case "coordinate":
		return pseudonymDegrees(value, numbers)
	case "etag":
		return hex.EncodeToString(r.stream(kind, value, 16))
	case "iban":
		out, ok = pseudonymIBAN(value, stream)
	case "ip":
		if out, ok = pseudonymIP(value, stream); !ok {
			out, ok = r.withoutPort(value)
		}
	case "name":
		return r.pseudonymName(value)
	default:
		return r.textPseudonym(value)
	}
	if !ok {
		return r.textPseudonym(value)
	}
	return out
}

// withoutPort is the pseudonym of an address that something else is written with: a port, a network's size, or "::ffff:"
// before an IPv4 one.
func (r *Redactor) withoutPort(value string) (string, bool) {
	var found []replacement
	for _, p := range findPersonal(value, false) {
		if p.kind == "ip" {
			found = append(found, replacement{p.from, p.to, r.Pseudonym("ip", value[p.from:p.to])})
		}
	}
	return splice(value, found), len(found) > 0 && strings.Trim(value, "0123456789abcdefABCDEF:.,/[] ") == ""
}

func (r *Redactor) textPseudonym(value string) string {
	if number, ok := pseudonymNumberText(value, r.streamOf("number")); ok {
		return number
	}
	b := r.stream("text", hmacNorm(value), max(utf8.RuneCountInString(value), 1))
	uuid := uuidRe.MatchString(value)
	if uuid || macRe.MatchString(value) {
		out := []byte(value)
		for i, c := range out {
			switch {
			case c == '-', c == ':', uuid && (i == 14 || i == 19): // a UUID's version and variant
			case isDigit(c):
				out[i] = '0' + b[i]%10
			case isUpper(c):
				out[i] = 'A' + b[i]%6
			default:
				out[i] = 'a' + b[i]%6
			}
		}
		return string(out)
	}
	// Embedded emails become email pseudonyms (8.5, algorithms v2). Match offsets are bytes;
	// i counts code points.
	emails := findEmails(value)
	var sb strings.Builder
	sb.Grow(len(value))
	i := 0
	for off := 0; off < len(value); {
		if len(emails) > 0 && off == emails[0][0] {
			m := value[off:emails[0][1]]
			sb.WriteString(r.compute("email", m))
			i += utf8.RuneCountInString(m)
			off += len(m)
			emails = emails[1:]
			continue
		}
		c, size := utf8.DecodeRuneInString(value[off:])
		sb.WriteRune(pseudonymChar(c, b[i]))
		off += size
		i++
	}
	return sb.String()
}

// ScanString runs the string detectors (algorithms.md 8.2) and customer patterns (8.6a).
func (r *Redactor) ScanString(s string) string { return r.scanString(s, true) }

// scanCode is scanString for an SQL key: its literals are gone already, and "token = other" there is a column, not a
// secret.
func (r *Redactor) scanCode(s string) string { return r.scan(s, false, true) }

// SessionID is the exchange's session (8.8): a keyed hash of its session cookie, never the value; "" when there is
// none. The cookie the response sets comes first, so a login that rotates the session joins the requests that follow it.
func (r *Redactor) SessionID(cookies, setCookies []string) string {
	v := sessionCookie(setCookies, true)
	if v == "" {
		v = sessionCookie(cookies, false)
	}
	if v == "" || r.masking {
		return ""
	}
	return hex.EncodeToString(r.stream("session", v, 16))
}

var deletedCookie = regexp.MustCompile(`(?i)^max-age=(?:0+$|-)`)

// sessionCookie is the usable session cookie with the smallest name (8.8) in Cookie headers, or in Set-Cookie headers
// (set).
func sessionCookie(headers []string, set bool) string {
	bestName, best := "", ""
	for _, h := range headers {
		parts := strings.Split(h, ";")
		deleted := false
		for i := range parts {
			parts[i] = strings.Trim(parts[i], " \t")
			deleted = deleted || set && i > 0 && deletedCookie.MatchString(parts[i])
		}
		if deleted {
			continue
		}
		if set {
			parts = parts[:1]
		}
		for _, part := range parts {
			name, v, ok := strings.Cut(part, "=")
			if !ok || name == "" {
				continue
			}
			v = unquoted(v)
			n := normName(name)
			if (strings.Contains(n, "sess") || strings.HasSuffix(n, "sid")) && (best == "" || name < bestName) && usableSession(v) {
				bestName, best = name, v
			}
		}
	}
	return best
}

// usableSession reports whether a cookie value can stand for a session (8.8): short, plain or personal values could be
// found by guessing.
func usableSession(v string) bool {
	return unguessable(v) && len(findPersonal(lenientDecode(v), false)) == 0
}

// holdsToken reports whether a decoded path segment holds what could be a secret: such a route would reach the counts,
// which are sent for every request.
func holdsToken(seg string) bool {
	return slices.ContainsFunc(strings.FieldsFunc(seg, notVisible), func(run string) bool { return len(run) >= 16 && varied(run) })
}

// SecretMarker is the marker that replaces a secret: it names the field, after scanning the name itself (it can carry
// data). The sender can choose the name, and a long one, put wherever its secret stands (8.9), would make the record
// explode.
func (r *Redactor) SecretMarker(name string) string {
	if len(name) > secretNameMax && utf8.RuneCountInString(name) > secretNameMax {
		return "[secret:long_name]"
	}
	return "[secret:" + asciiLower(r.ScanString(name)) + "]" // the case tells some tokens
}

// unset reports whether a secret field holds nothing, or yes or no: kept, since there is nothing to hide and an app asks
// whether a password is set.
func unset(value any) bool {
	switch v := value.(type) {
	case nil, bool:
		return true
	case string:
		return v == "" || yesOrNo.MatchString(asciiLower(v))
	case []any:
		return len(v) == 0
	case *Object:
		return len(v.Keys) == 0
	}
	n, _ := numberOf(value)
	return n == "0" || n == "1"
}

var yesOrNo = regexp.MustCompile(`^(?:true|false|on|off)$`)

// secretValue is what a secret field exports.
func (r *Redactor) secretValue(name string, value any) any {
	if unset(value) {
		return value
	}
	return r.SecretMarker(name)
}

// scanString applies the detectors; capLength false keeps strings over the pattern cap (match keys: replay has no
// customer patterns and must compute the same key).
func (r *Redactor) scanString(s string, capLength bool) string { return r.scan(s, capLength, false) }

func (r *Redactor) scan(s string, capLength, code bool) string {
	if utf8.RuneCountInString(s) < 6 {
		return s
	}
	if marker, ok := r.carriedWhole[s]; ok {
		return marker
	}
	if r.carried != nil {
		s = r.carried.Replace(s)
	}
	if !mayNameField.MatchString(s) {
		return r.scanUnkeyed(s, capLength, code)
	}
	// What a column's name rules is done with that: scanned again, a pseudonym would get one of its own.
	var out strings.Builder
	last := 0
	scan := func(s string) string { return r.scanUnkeyed(s, capLength, code) }
	for _, m := range fieldMessage.FindAllStringSubmatchIndex(s, -1) {
		first := 1 + slices.IndexFunc(m[2:], func(at int) bool { return at >= 0 })/2
		name, value, redact := first, first+1, r.redactNamedText
		switch {
		case first == 1:
			redact = r.redactKey
		case first >= valueFirst:
			name, value = value, name
		}
		red, ok := redact(s[m[2*name]:m[2*name+1]], s[m[2*value]:m[2*value+1]], scan)
		if !ok {
			continue
		}
		out.WriteString(scan(s[last:m[2*value]]) + red)
		last = m[2*value+1]
	}
	return out.String() + scan(s[last:])
}

// redactNamedText redacts the value that a text gives a field, and reports whether its name rules it. scan is for one that
// the name leaves as it is.
func (r *Redactor) redactNamedText(name, value string, scan func(string) string) (string, bool) {
	extra := r.extraColumns[normName(name)]
	if !isSecretField(name, value, nil) && r.kindOf(name, value, extra, nil) == "" && !fieldOf(name).link {
		return "", false
	}
	red := jsString(r.RedactField(name, value, extra))
	if red == value {
		red = scan(value)
	}
	return red, true
}

// redactKey redacts the value of a Postgres key. Of several columns each has its own; when a value has a comma in it, the
// first column that rules it rules all.
func (r *Redactor) redactKey(key, value string, scan func(string) string) (string, bool) {
	columns := strings.SplitN(key, ",", keyColumnsMax+1)
	columns = columns[:min(len(columns), keyColumnsMax)]
	for i, c := range columns {
		columns[i] = ""
		if m := keyColumn.FindStringSubmatch(c); m != nil {
			columns[i] = m[1]
		}
	}
	if values := strings.Split(value, ", "); len(columns) > 1 && len(columns) == len(values) {
		ruled := false
		for i, v := range values {
			red, ok := r.redactNamedText(columns[i], v, scan)
			if !ok {
				red = scan(v)
			}
			values[i], ruled = red, ruled || ok
		}
		return strings.Join(values, ", "), ruled
	}
	for _, c := range columns {
		if red, ok := r.redactNamedText(c, value, scan); ok {
			return red, true
		}
	}
	return "", false
}

func (r *Redactor) scanUnkeyed(s string, capLength, code bool) string {
	s = scanSecrets(s)
	if !code {
		s = r.scanTold(r.scanPairs(s), s, false)
	}
	if r.pseudonymize || r.masking {
		s = r.replacePersonal(s, findPersonal(readText(s), r.masking))
	}
	if !code && (r.policy.Names || r.namesRecorded) {
		var names []personal
		for _, m := range findNames(readText(s)) {
			names = append(names, personal{m[0], m[1], "name"})
		}
		s = r.replacePersonal(s, names)
	}
	return r.scanPatterns(s, capLength)
}

// readText is what personal data is found in: text with JSON escapes (NDJSON, an error quoting a JSON body) is judged by
// what it decodes to (8.2).
func readText(s string) string {
	if d := unescapeIfNeeded(s); d != nil {
		return d.text
	}
	return s
}

// replacePersonal replaces what was found in readText(s) where it came from.
func (r *Redactor) replacePersonal(s string, found []personal) string {
	if len(found) == 0 {
		return s
	}
	d := unescapeIfNeeded(s)
	var by []replacement
	for _, f := range found {
		if d == nil {
			by = append(by, replacement{f.from, f.to, r.Pseudonym(f.kind, s[f.from:f.to])})
			continue
		}
		was := d.text[f.from:f.to]
		red := r.Pseudonym(f.kind, was)
		if red == was {
			continue
		}
		if d.bareBackslash(f.from) {
			red = `\` + red
		}
		by = append(by, replacement{d.rawAt(f.from), d.rawAt(f.to), red})
	}
	return splice(s, by)
}

// scanPatterns applies customer patterns (8.6a), in the full redactor only.
func (r *Redactor) scanPatterns(s string, capLength bool) string {
	if len(r.patterns) == 0 || !r.pseudonymize {
		return s
	}
	// Bound the cost of customer patterns per string (8.6a): longer strings are replaced whole.
	if capLength && len(s) > patternMaxCodePoints && utf8.RuneCountInString(s) > patternMaxCodePoints {
		return "[redacted:too_long]"
	}
	var d *decoded
	var written, read *runeText
	decode := func() { // again only after a replacement
		d, written = unescapeIfNeeded(s), newRuneText(s)
		if d != nil {
			read = newRuneText(d.text)
		}
	}
	decode()
	for _, p := range r.patterns {
		var found []replacement
		var decoded [][2]int // the matches in the decoded text, where they were written
		if d != nil {
			for _, match := range findMatches(p, read) {
				decoded = append(decoded, [2]int{d.rawAt(match[0]), d.rawAt(match[1])})
				for _, m := range aroundPseudonyms(d.text, match) {
					from, to := d.rawAt(m[0]), d.rawAt(m[1])
					red := r.Pseudonym("text", d.text[m[0]:m[1]])
					if strings.IndexByte(s[from:to], '\\') >= 0 {
						q := jsonString(red)
						red = q[1 : len(q)-1]
					}
					if d.bareBackslash(m[0]) {
						red = `\` + red
					}
					found = append(found, replacement{from, to, red})
				}
			}
		}
		// As written too, for text whose "\" is not an escape (a pattern for DOMAIN\user).
		k := 0
		for _, match := range findMatches(p, written) {
			for k < len(decoded) && decoded[k][1] <= match[0] {
				k++
			}
			if k >= len(decoded) || decoded[k][0] >= match[1] {
				for _, m := range aroundPseudonyms(s, match) {
					found = append(found, replacement{m[0], m[1], r.Pseudonym("text", s[m[0]:m[1]])})
				}
			}
		}
		if len(found) > 0 {
			s = splice(s, found)
			decode()
		}
	}
	return s
}

// scanSpanningPatterns pseudonymises the customer-pattern matches that span a "/" of a path (8.2): found over the
// leniently decoded path, and replaced where they came from; the text between the "/" of the replacement is
// percent-encoded when the original was.
func (r *Redactor) scanSpanningPatterns(path string) string {
	if len(r.patterns) == 0 || !r.pseudonymize {
		return path
	}
	d := lenientDecodeMap(path) // again only after a replacement
	read := newRuneText(d.text)
	for _, p := range r.patterns {
		var found []replacement
		for _, match := range findMatches(p, read) {
			if !strings.Contains(path[d.rawAt(match[0]):d.rawAt(match[1])], "/") {
				continue // judged in its segment
			}
			for _, m := range aroundPseudonyms(d.text, match) {
				from, to := d.rawAt(m[0]), d.rawAt(m[1])
				red := r.Pseudonym("text", d.text[m[0]:m[1]])
				if strings.Contains(path[from:to], "%") {
					parts := strings.Split(red, "/")
					for i := range parts {
						parts[i] = encodeURIComponent(parts[i])
					}
					red = strings.Join(parts, "/")
				}
				found = append(found, replacement{from, to, red})
			}
		}
		if len(found) > 0 {
			path = splice(path, found)
			d = lenientDecodeMap(path)
			read = newRuneText(d.text)
		}
	}
	return path
}

// Detects reports whether any built-in detector (8.2) matches s. It does not depend on the mode, so record and
// replay agree.
func (r *Redactor) Detects(s string) bool {
	if utf8.RuneCountInString(s) < 6 {
		return false
	}
	secret := func(s string) bool {
		likely := likelySecrets(s)
		for i, p := range secretPatterns {
			if likely&(1<<i) != 0 && (p.is == nil && p.re.MatchString(s) || p.is != nil && len(secretRanges(p, s)) > 0) {
				return true
			}
		}
		return len(r.findPairs(s, false)) > 0
	}
	if secret(s) {
		return true
	}
	if d := unescapeIfNeeded(s); d != nil {
		if s = d.text; secret(s) {
			return true
		}
	}
	return len(findTold(s, s)) > 0 || len(findPersonal(s, false)) > 0
}

// secretMarker is what replaced a secret.
var secretMarker = regexp.MustCompile(`^\[secret:[^\]\[]*\]$`)

// RouteTemplate is the inbound route when the framework gives none (algorithms.md 3).
func (r *Redactor) RouteTemplate(path string) string {
	segs := strings.Split(TemplatePath(path), "/")
	for i, seg := range segs {
		if seg == ":id" {
			continue
		}
		if i > 1 && segs[i-1] == "" { // after "//": a URL in the path
			if from, to := urlPassword(seg, 0); from < to {
				segs[i] = ":id"
				continue
			}
		}
		// A marker is, in a replay, what was a token when it was recorded.
		if d := lenientDecode(seg); secretMarker.MatchString(d) || holdsToken(d) || r.Detects(d) {
			segs[i] = ":id"
		}
	}
	return strings.Join(segs, "/")
}

// repeatsKey reports whether an object in JSON text names a key twice: the value parsed from it lacks the first one's, the
// text does not.
func repeatsKey(text string, parsed any) bool {
	var keys func(v any) int
	keys = func(v any) (n int) {
		switch x := v.(type) {
		case *Object:
			n = len(x.Keys)
			for _, e := range x.Vals {
				n += keys(e)
			}
		case []any:
			for _, e := range x {
				n += keys(e)
			}
		}
		return n
	}
	colons := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case ':':
			colons++
		case '"':
			for i++; text[i] != '"'; i++ {
				if text[i] == '\\' {
					i++
				}
			}
		}
	}
	return colons != keys(parsed)
}

// redactText redacts a string leaf: JSON text structurally (8.2), anything else with the detectors.
func (r *Redactor) redactText(s string) string {
	if len(s) <= embeddedJSONMax {
		if v, ok := jsonText(s); ok {
			return rewritten(s, v, r.RedactJSON)
		}
	}
	if red, ok := r.redactPacked(s); ok {
		return red
	}
	return r.ScanString(s)
}

// packed is base64 in either alphabet, of so many characters or more.
func packed(s string, least int) bool {
	digits := strings.TrimRight(s, "=")
	if len(digits) < least || len(s)-len(digits) > 2 {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if c := digits[i]; !isWordByte(c) && c != '+' && c != '/' && c != '-' {
			return false
		}
	}
	return true
}

// unwrapped is base64 in lines, as mail and GitHub's API have it, as one. Any other text is returned as it is.
func unwrapped(s string) string {
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	for i, line := range lines {
		if i < len(lines)-1 || strings.HasSuffix(s, "\n") {
			line = strings.TrimSuffix(line, "\r")
		}
		if line == "" || i == 0 && len(strings.TrimRight(line, "=")) < 16 || i < len(lines)-1 && strings.HasSuffix(line, "=") || strings.HasPrefix(line, "=") {
			return s
		}
		lines[i] = line
	}
	return strings.Join(lines, "")
}

// unprinted reports whether s has a character that no text has in it.
func unprinted(s string) bool {
	return strings.ContainsFunc(s, func(c rune) bool { return c < ' ' && c != '\t' && c != '\n' && c != '\r' || c == 0x7f })
}

// redactPacked is for a text that is another one in base64, as Google Pub/Sub sends a message (8.2): that one redacted and
// packed again, in the same letters. ok is false when it holds nothing to hide, or no text. The masker writes
// every one of them in one way: how a raw value was packed cannot be told from its pseudonym, which has another length (2.5).
func (r *Redactor) redactPacked(s string) (out string, ok bool) {
	if strings.Contains(s, "\n") {
		s = unwrapped(s)
	}
	least := 16 // 12 bytes
	if r.masking {
		least = 11 // the pseudonym of an IPv4 address of 12 bytes can have 8
	}
	if !packed(s, least) {
		return "", false
	}
	digits := strings.TrimRight(s, "=")
	encoding := base64.RawStdEncoding
	url := strings.ContainsAny(digits, "-_")
	if url {
		encoding = base64.RawURLEncoding
	}
	// Its start says enough of nearly all others: random bytes, a picture, a word.
	start, err := encoding.DecodeString(digits[:min(24, len(digits)&^3)])
	if err != nil || unprinted(string(start)) {
		return "", false
	}
	b, err := encoding.DecodeString(digits)
	text := string(b)
	if err != nil || !utf8.ValidString(text) || unprinted(text) {
		return "", false
	}
	red := r.redactText(text)
	if r.masking {
		return base64.RawStdEncoding.EncodeToString([]byte(red)), true
	}
	if red == text {
		return "", false
	}
	if len(digits) < len(s) || len(s)%4 == 0 {
		encoding = encoding.WithPadding(base64.StdPadding)
	}
	return encoding.EncodeToString([]byte(red)), true
}

// jsonText is the object or array that a text is as JSON. It panics on one too deep to read, so that the body is dropped
// as unparseable, or the exchange, as in the other SDKs.
func jsonText(s string) (v any, ok bool) {
	if !strings.HasPrefix(s, "{") && !strings.HasPrefix(s, "[") {
		return nil, false
	}
	v, err := parseJSON([]byte(s))
	if errors.Is(err, errTooDeep) {
		panic(err)
	}
	return v, err == nil
}

// rewritten is a JSON text after redact: byte for byte as it was when that changed nothing.
func rewritten(text string, v any, redact func(any) any) string {
	before := jsonString(v)
	if after := jsonString(redact(v)); after != before || repeatsKey(text, v) {
		return after
	}
	return text
}

// b64Text is the text that base64 holds, if it is UTF-8. Another client may leave out the padding.
func b64Text(b64 string) (text string, ok bool) {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(b64, "="))
	return string(b), err == nil && utf8.Valid(b)
}

// redactBytes: bytes with no field rule; UTF-8 text is redacted as a string leaf, other bytes are kept (8.1).
func (r *Redactor) redactBytes(o *Object) any {
	text, ok := b64Text(o.Vals["$b64"].(string))
	if !ok {
		return o
	}
	red := r.redactText(text)
	if red == text {
		return o
	}
	return tagged("$b64", base64.StdEncoding.EncodeToString([]byte(red)))
}

func tagged(tag, v string) *Object {
	o := &Object{Vals: map[string]any{}}
	o.Set(tag, v)
	return o
}

var (
	notFinite = regexp.MustCompile(`^[+-]?(?:[Ss]?[Nn][Aa][Nn]|[Ii][Nn][Ff](?:[Ii][Nn][Ii][Tt][Yy])?)$`)
	exponent  = regexp.MustCompile(`^([+-]?[0-9.]+)([eE][+-]?[0-9]{1,6})$`)
)

// pseudoTag pseudonymises the payload of a tagged value under a PII field rule and keeps the tag (8.1).
func (r *Redactor) pseudoTag(kind string, o *Object) any {
	tag := o.Keys[0]
	v, ok := o.Vals[tag].(string)
	if !ok {
		return o
	}
	if r.masking {
		return r.Pseudonym(kind, v)
	}
	switch {
	case tag == "$b64" && isBase64(v): // other text there is a client's
		text, ok := b64Text(v)
		if !ok {
			return tagged("$b64", "")
		}
		return tagged("$b64", base64.StdEncoding.EncodeToString([]byte(r.Pseudonym(kind, text))))
	case tag == "$date": // stays one, whatever the sender put there
		if !r.pseudonymize {
			return o
		}
		date, ok := pseudonymDate(v, r.streamOf("date"))
		if !ok {
			date = "2000-01-01T00:00:00.000Z"
		}
		return tagged("$date", date)
	}
	// A decimal can be no number, or be written with an exponent.
	if notFinite.MatchString(v) {
		return o
	}
	if m := exponent.FindStringSubmatch(v); m != nil {
		return tagged(tag, r.Pseudonym(kind, m[1])+m[2])
	}
	return tagged(tag, r.Pseudonym(kind, v))
}

func isTagValue(v any) (*Object, bool) {
	o, ok := v.(*Object)
	if !ok || !isTag(o) {
		return nil, false
	}
	return o, true
}

// applyKind applies a PII kind to texts, numbers, tagged values and array elements; ok is false for other values. parent is
// the field that the value is of.
func (r *Redactor) applyKind(kind string, value any, path []string, parent *field) (any, bool) {
	if !fits(kind, value, parent) {
		return r.RedactJSON(value), true
	}
	if s, ok := value.(string); ok {
		return r.Pseudonym(kind, s), true
	}
	if n, ok := numberOf(value); ok {
		return r.numberPseudonym(kind, n), true
	}
	if o, ok := isTagValue(value); ok {
		return r.pseudoTag(kind, o), true
	}
	a, ok := value.([]any)
	if !ok {
		return nil, false
	}
	var ps []string
	if path != nil {
		ps = append(append([]string(nil), path...), "*")
	}
	out := make([]any, len(a))
	for i, x := range a {
		if out[i], ok = r.applyKind(kind, x, ps, parent); !ok {
			out[i] = r.redactJSON(x, ps, parent)
		}
	}
	return out, true
}

// numberOf is a number as its text in JSON.
func numberOf(v any) (json.Number, bool) {
	switch x := v.(type) {
	case json.Number:
		return x, true
	case float64:
		return json.Number(jsNumber(x)), true
	case int64:
		return json.Number(strconv.FormatInt(x, 10)), true
	case int:
		return json.Number(strconv.Itoa(x)), true
	}
	return "", false
}

// scanNumber: a number that is a card's becomes another card's, also written as 4111111111111111.0.
func (r *Redactor) scanNumber(n json.Number) any {
	if s := canonicalNumber(n); digitsRe.MatchString(s) && isCard(s) {
		return r.numberPseudonym("card", n)
	}
	return n
}

// numberPseudonym is the pseudonym of a number, which stays one (8.5): an app that reads a number must not get text in a
// replay.
func (r *Redactor) numberPseudonym(kind string, n json.Number) any {
	if r.masking {
		return r.Pseudonym(kind, string(n))
	}
	if !r.pseudonymize {
		return n
	}
	if kind == "coordinate" {
		return json.Number(pseudonymNumber(string(n), r.streamOf("number"), true))
	}
	text := canonicalNumber(n)
	if digitsRe.MatchString(text) {
		out, ok := "", false
		switch {
		case kind == "date":
			out, ok = pseudonymDate(text, r.streamOf(kind))
		case kind == "month":
			out, ok = pseudonymMonth(text, r.streamOf("date"))
		case kind == "phone" && len(text) >= 7:
			out, ok = pseudonymPhone(text, r.streamOf(kind)), true
		case kind == "card" && isCard(text):
			out, ok = pseudonymCard(text, r.streamOf(kind)), true
		}
		if ok {
			return json.Number(cmp.Or(strings.TrimLeft(out, "0"), "0")) // no number is written with zeros in front: 31 can become 08
		}
	}
	return json.Number(pseudonymNumber(text, r.streamOf("number"), false))
}

// identifier is the name of a setting, a variable or a header, not of a person: NODE_ENV, custom:tier, maxRetries,
// Content-Type, Subject.
var identifier = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9]*(?:[_:][A-Za-z0-9]+)+|[a-z]+(?:[A-Z][a-z0-9]*)+|` +
	`(?:Content|X|MIME|Message|List|Reply|Return|Received|DKIM|ARC|User|Cache|Accept)-[A-Za-z0-9-]+|` +
	`From|To|Cc|Bcc|Subject|Date|Received|Sender)$`)

// kindOf is the kind that rules a field, by its name; extra: a customer's field.
func (r *Redactor) kindOf(name string, value any, extra bool, beside *besides) string {
	if extra {
		return "text"
	}
	norm := normName(name)
	if r.keep[norm] {
		return ""
	}
	// {"name": "NODE_ENV", "value": "production"}: no person is called so.
	if s, ok := value.(string); ok && norm == "name" && beside.holdsValue() && identifier.MatchString(s) {
		return ""
	}
	return piiKindOf(name, value)
}

// RedactField redacts one named value (query parameter, form field, SQL column, mapped SQL parameter).
func (r *Redactor) RedactField(name string, value any, extraText bool) any {
	return r.redactField(name, value, extraText, nil)
}

func (r *Redactor) redactField(name string, value any, extraText bool, beside *besides) any {
	if isSecretField(name, value, beside) {
		return r.secretValue(name, value)
	}
	kind := r.kindOf(name, value, extraText, beside)
	if kind == "" {
		return r.RedactJSON(r.withoutLink(name, value))
	}
	parent := fieldOf(name)
	if out, ok := r.applyKind(kind, value, nil, &parent); ok {
		return out
	}
	return r.redactJSON(value, nil, &parent)
}

// withoutLink is the value of a field such as "invite_url" or "invite_urls", without the tokens in it.
func (r *Redactor) withoutLink(name string, value any) any {
	if !fieldOf(name).link {
		return value
	}
	switch v := value.(type) {
	case string:
		return r.scanTold(v, v, true)
	case []any:
		out := make([]any, len(v))
		for i, one := range v {
			if s, ok := one.(string); ok {
				one = r.scanTold(s, s, true)
			}
			out[i] = one
		}
		return out
	}
	return value
}

func (r *Redactor) pathMatches(path []string) bool {
	for _, p := range r.jsonPaths {
		if len(p) != len(path) {
			continue
		}
		ok := true
		for i := range p {
			if p[i] != "*" && p[i] != path[i] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// RedactJSON redacts a parsed JSON value (see parseJSON for the value shapes).
func (r *Redactor) RedactJSON(v any) any { return r.redactJSON(v, nil, nil) }

// redactJSON is RedactJSON of what stands at path. parent is the field it is the value of, when that is personal data.
func (r *Redactor) redactJSON(v any, path []string, parent *field) any {
	tracking := len(r.jsonPaths) > 0
	sub := func(k string) []string {
		if !tracking {
			return nil
		}
		return append(append([]string(nil), path...), k)
	}
	switch x := v.(type) {
	case string:
		return r.redactText(x)
	case json.Number, float64, int64, int:
		n, _ := numberOf(x)
		return r.scanNumber(n)
	case []any:
		out := make([]any, len(x))
		item := sub("*")
		extra := tracking && r.pathMatches(item) // $.tags[*]
		if isPairList(x) {
			extra = extra || tracking && r.pathMatches(append(item[:len(item):len(item)], "*"))
			for i, e := range x {
				out[i] = r.redactPair(e.([]any), extra)
			}
			return out
		}
		for i, e := range x {
			if extra {
				if red, ok := r.applyKind("text", e, item, parent); ok {
					out[i] = red
					continue
				}
			}
			out[i] = r.redactJSON(e, item, parent)
		}
		return out
	case *Object:
		if isTag(x) {
			return r.redactTag(x)
		}
		out := &Object{Keys: make([]string, 0, len(x.Keys)), Vals: make(map[string]any, len(x.Keys))}
		rejected, held := rejectedField(x)
		naming, named := namedField(x.Keys, func(i int) any { return x.Vals[x.Keys[i]] },
			func(i int) bool { return tracking && r.pathMatches(sub(x.Keys[i])) })
		beside := &besides{names: x.Keys}
		received, said, repeated := "", "", "" // what Valibot received, and that redacted
		if text, ok := x.Vals["received"].(string); ok && slices.Contains(held, "received") {
			received = text
			said, repeated = r.redactReceived(rejected, text)
		}
		for i, k := range x.Keys {
			val, p := x.Vals[k], sub(k)
			extra := tracking && r.pathMatches(p)
			ok := r.ScanString(k) // keys can carry data too; the rules below still use the original name
			if i == naming && !extra {
				out.Set(ok, r.ScanString(named)) // the name of a field, not of a person
				continue
			}
			if received != "" && k == "received" && !extra {
				out.Set(ok, said)
				continue
			}
			if text, isText := val.(string); isText && received != "" && k == "message" && !extra && strings.Contains(text, received) {
				// It says so again: 'Invalid format: Expected /[0-9]/ but received "hunter2"'.
				parts := strings.Split(text, received)
				for i, part := range parts {
					parts[i] = r.ScanString(part)
				}
				out.Set(ok, strings.Join(parts, repeated))
				continue
			}
			given := ""
			if slices.Contains(held, k) {
				given = rejected
			} else if naming >= 0 && holdsNamed(k) {
				given = named
			}
			part := ""
			if parent != nil && !r.keep[normName(k)] {
				part = parent.partKind(normName(k))
			}
			if given == "" && !extra && part == "" && saysNothing(k) {
				out.Set(ok, r.redactJSON(r.withoutLink(k, val), p, nil))
				continue
			}
			name, secret := k, isSecretField(k, val, beside)
			if !secret && given != "" {
				name, secret = given, isSecretField(given, val, nil)
			}
			if secret {
				red := r.secretValue(name, val)
				out.Set(ok, red)
				if marker, isText := red.(string); isText && red != val {
					r.carry(val, marker, name)
				}
				continue
			}
			var inner *field
			kind := r.kindOf(name, val, extra, beside)
			if kind != "" {
				f := fieldOf(name)
				inner = &f
			} else if part != "" {
				inner = parent
				if fits(part, val, nil) {
					kind = part
				}
			}
			if kind != "" {
				if red, done := r.applyKind(kind, val, p, inner); done {
					out.Set(ok, red)
					continue
				}
			}
			if given != "" {
				val = r.withoutLink(name, val)
			}
			out.Set(ok, r.redactJSON(val, p, inner))
		}
		return out
	}
	return v
}

// fieldName is what can be the name of a field in the first row of a table.
var fieldName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

// orderWords are what a sort order or a rule says of a field: {"order": [["name", "asc"]]}.
var orderWords = toSet("asc desc ascending descending required optional")

// isPairList reports whether a list holds pairs of two texts only, of which a first one names a secret or personal data:
// names with their values.
func isPairList(list []any) bool {
	named := false
	for _, v := range list {
		p, ok := v.([]any)
		if !ok || len(p) != 2 {
			return false
		}
		name, isName := p[0].(string)
		if _, ok := p[1].(string); !ok || !isName {
			return false
		}
		named = named || !saysNothing(name)
	}
	return named
}

// redactPair redacts one of a list of names with their values, as headers can be kept: ["authorization", "Basic ..."] (8.1).
func (r *Redactor) redactPair(pair []any, extra bool) []any {
	name, value := pair[0].(string), pair[1].(string)
	// The first row of a table, ["name", "email"], or an order, ["name", "asc"].
	if !extra && (fieldName.MatchString(value) && !saysNothing(value) || orderWords[strings.ToLower(value)]) && fieldOf(name).secret == "" {
		return []any{r.redactText(name), value}
	}
	out := jsString(r.RedactField(name, value, extra))
	if out != value && isSecretField(name, value, nil) {
		r.carry(value, out, name)
	}
	if extra && saysNothing(name) {
		return []any{r.Pseudonym("text", name), out}
	}
	return []any{r.redactText(name), out}
}

// redactReceived redacts what Valibot received for a field, which it writes in quotes: as the value of "received", and as a
// "message" repeats it, with the short marker of a text (8.2).
func (r *Redactor) redactReceived(name, text string) (received, repeated string) {
	value, closed := strings.CutSuffix(text[1:], `"`)
	red := jsString(r.RedactField(name, value, false))
	short := red
	if red != value && isSecretField(name, value, nil) {
		r.carry(value, red, name)
		short = textMarker(name)
	}
	end := ""
	if closed {
		end = `"`
	}
	return `"` + red + end, `"` + short + end
}

// redactTag redacts a tagged value with no field rule: one that says what its tag promises is kept, and any other is a text
// (8.1).
func (r *Redactor) redactTag(o *Object) any {
	tag := o.Keys[0]
	v, ok := o.Vals[tag].(string)
	if !ok || tag == "$date" && dateTag.MatchString(v) {
		return o
	}
	if tag == "$b64" && isBase64(v) {
		return r.redactBytes(o)
	}
	return tagged(tag, r.redactText(v))
}

// tablePrefix is the length of what all these columns start with, up to a "_" or ".": ORMs put the table there
// (settings_key, settings_value).
func tablePrefix(names []string) int {
	if len(names) < 2 {
		return 0
	}
	end := strings.LastIndexAny(names[0], "_.") + 1
	for _, name := range names {
		for end > 0 && !strings.HasPrefix(name, names[0][:end]) {
			end = strings.LastIndexAny(names[0][:end-1], "_.") + 1
		}
	}
	return end
}

func holdsNamed(name string) bool { return namedKeys[normName(name)] }

// namedField is the field whose value stands beside its name (8.1), in an object or a row with these names: where the
// name is, and the name, when that says what the value is. at is -1 when there is none. A field that a customer listed
// (isExtra), which holds what is to be masked, only names secrets.
func namedField(names []string, valueAt func(int) any, isExtra func(int) bool) (at int, name string) {
	if !slices.ContainsFunc(names, holdsNamed) {
		return -1, ""
	}
	norms := make([]string, len(names))
	for i, n := range names {
		norms[i] = normName(n)
	}
	at = -1                  // the first that names personal data, unless another one names a secret
	var looked, degrees bool // whether a value is of degrees: looked at once, since a sender can name many
	for _, key := range namingKeys {
		for i, norm := range norms {
			if norm != key {
				continue
			}
			named, ok := valueAt(i).(string)
			if !ok || utf8.RuneCountInString(named) > 64 {
				continue
			}
			f := fieldOf(named)
			if f.secret != "" {
				return i, named
			}
			// "Danny Street" and "Long" are people: a label with a space in it must be a field's name in full.
			if at >= 0 || f.kind == "" && !f.link || isExtra(i) || (f.ending || f.link) && strings.ContainsAny(named, " \t\n\r\f") {
				continue
			}
			if f.kind == "coordinate" {
				if !looked {
					looked = true
					for j, n := range norms {
						degrees = degrees || namedKeys[n] && piiKindOf(named, valueAt(j)) != ""
					}
				}
				if !degrees {
					continue
				}
			}
			at, name = i, named
		}
	}
	return at, name
}

// rejectedField is the field that a validation error or a JSON Patch operation is about, when its name says something,
// and the keys that hold what was sent for it (8.1).
func rejectedField(o *Object) (name string, held []string) {
	// Ajv writes a path as a text: "/user/password", or ".user.password". So do a patch and TypeBox, whose "path" is no
	// URL's.
	pointer := o.Vals["instancePath"]
	if pointer == nil {
		pointer = o.Vals["dataPath"]
	}
	if s, ok := pointer.(string); ok && (strings.HasPrefix(s, "/") || strings.HasPrefix(s, ".")) {
		return fieldAt(steps(s, "/."), "data")
	}
	path := o.Vals["path"]
	s, isText := path.(string)
	_, isPatch := o.Vals["op"].(string)
	_, isError := o.Vals["message"].(string)
	if strings.HasPrefix(s, "/") && (isPatch || isError) {
		return fieldAt(steps(s, "/"), "value")
	}
	if isText && strings.Contains(s, "/") {
		path = nil
	}
	loc := o.Vals["loc"]
	if s, ok := loc.(string); ok && strings.Contains(s, "/") {
		loc = nil
	}
	held = []string{"input", "value", "instance", "data", "originalValue"}
	// Valibot's is the value in quotes, any other validator's the name of a type.
	if s, _ := o.Vals["received"].(string); strings.HasPrefix(s, `"`) {
		held = append(held, "received")
	}
	for _, at := range []any{loc, path} {
		list, isList := at.([]any)
		if s, ok := at.(string); ok {
			list = []any{s}
		} else if !isList {
			continue
		}
		if name, held := fieldAt(list, held...); name != "" {
			return name, held
		}
	}
	return "", nil
}

func steps(path, separators string) []any {
	var out []any
	for _, step := range strings.FieldsFunc(path, func(c rune) bool { return strings.ContainsRune(separators, c) }) {
		out = append(out, step)
	}
	return out
}

// fieldAt is the last step of a path that is no place in a list. A step can say more than its name: {"type": "object",
// "key": "password"}.
func fieldAt(path []any, held ...string) (string, []string) {
	last := ""
	for _, step := range slices.Backward(path) {
		if o, ok := step.(*Object); ok {
			step = o.Vals["key"]
		}
		name, ok := step.(string)
		if !ok || strings.Trim(name, "0123456789") == "" || name == "-" {
			continue
		}
		if last != "" {
			name += "[" + last + "]" // "first" says what it is in "name"
		}
		if !saysNothing(name) || last == "" && fieldOf(name).link {
			return name, held
		}
		if last != "" {
			break
		}
		last = name
	}
	return "", nil
}

// RedactHeaders lower-cases names, replaces secret headers and scans the rest.
func (r *Redactor) RedactHeaders(h map[string][]string) map[string][]string {
	out := make(map[string][]string, len(h))
	for raw, vals := range h {
		name := asciiLower(raw)
		if hashHeader.MatchString(name) && !isSecretName(name) { // x-shopify-hmac-sha256 signs the body
			continue
		}
		if secretHeaders[name] || r.extraSecretHeaders[name] || slices.ContainsFunc(vals, func(v string) bool { return isSecretField(name, v, nil) }) {
			marker := r.SecretMarker(name)
			out[name] = []string{marker}
			if r.found != nil {
				for _, v := range vals {
					for _, secret := range headerSecrets(name, v) {
						r.carry(secret, marker, "")
					}
					if !strings.Contains(name, "cookie") {
						r.carry(v, marker, name)
					}
					if _, password, ok := basicPair(v); ok {
						r.carry(password, marker, "password")
					}
				}
			}
			continue
		}
		if prev, ok := out[name]; ok && len(prev) == 1 && strings.HasPrefix(prev[0], "[secret:") {
			continue
		}
		for _, v := range vals {
			var red string
			switch {
			case ipHeaders[name]:
				parts := strings.Split(v, ",")
				for i, e := range parts {
					e = strings.Trim(e, " \t")
					if e != "" {
						e = r.Pseudonym("ip", e)
					}
					parts[i] = e
				}
				red = strings.Join(parts, ", ")
			case name == "forwarded", userHeaders[name]:
				red = r.Pseudonym("text", v)
			case etagHeaders[name]:
				red = r.redactTags(v)
			case urlHeaders[name]:
				red = r.RedactURL(v)
			default:
				if kind := r.kindOf(name, v, false, nil); kind != "" {
					red = r.Pseudonym(kind, v)
				} else {
					red = r.redactText(r.withoutLink(name, v).(string))
				}
			}
			out[name] = append(out[name], red)
		}
	}
	return out
}

// redactTags redacts a header with entity tags (8.4), which most servers make from the body: anyone could check what they
// guess the body says against one. Their pseudonym, in hexadecimal, is as good to compare with, and the marks around it
// stay.
func (r *Redactor) redactTags(v string) string {
	if httpDate.MatchString(v) { // If-Range can have one
		return v
	}
	hidden := func(tag string) string {
		if versionTag.MatchString(tag) {
			return tag
		}
		return r.Pseudonym("etag", tag)
	}
	var out strings.Builder
	for i := 0; i < len(v); {
		if v[i] == '"' {
			tag, _, closed := strings.Cut(v[i+1:], `"`)
			out.WriteString(`"` + hidden(tag))
			if i += 1 + len(tag); closed {
				out.WriteByte('"')
				i++
			}
			continue
		}
		text := v[i : i+indexAnyOr(v[i:], `",`)] // spaces, W/, *, or a tag without its quotes
		i += len(text)
		tag := strings.Trim(text, " \t")
		before, after, _ := strings.Cut(text, tag)
		if weak, ok := strings.CutPrefix(tag, "W/"); ok {
			tag = "W/" + hidden(weak)
		} else if tag != "*" {
			tag = hidden(tag)
		}
		out.WriteString(before + tag + after)
		if i < len(v) && v[i] == ',' {
			out.WriteByte(',')
			i++
		}
	}
	return out.String()
}

// RedactURL drops userinfo, keeps scheme and host, scans the path and redacts every query part.
func (r *Redactor) RedactURL(u string) string {
	// A fragment can carry tokens (OAuth implicit flow): it is redacted like a query string, unless it is an address of the
	// app's own: "/#/reset/...".
	if before, fragment, ok := strings.Cut(u, "#"); ok {
		link := isLinkAddress(before)
		before = r.RedactURL(before) + "#"
		if !strings.HasPrefix(fragment, "/") && !strings.HasPrefix(fragment, "!/") {
			return before + r.redactQuery(fragment, link)
		}
		path, query, hasQ := strings.Cut(fragment, "?")
		out := before + r.redactPathOf(path, link)
		if hasQ {
			out += "?" + r.redactQuery(query, link || isLinkAddress(path))
		}
		return out
	}
	base, query, hasQ := strings.Cut(u, "?")
	if m := urlHead.FindStringSubmatchIndex(base); m != nil {
		scheme, host := base[m[2]:m[3]], base[m[4]:m[5]]
		hadUser := m[4] > len(scheme)
		var rest string
		// A "userinfo" with a backslash may really be host\path (WHATWG for http(s)): nothing after
		// its @ is trusted as host, it is all scanned as path, behind an empty host and a `\` so that
		// redacting the output again (masker, replay keys) also scans it.
		if hadUser && strings.IndexByte(base[len(scheme):m[4]], '\\') >= 0 {
			host, rest = `\`, r.redactPath(base[m[4]:])
		} else {
			// A secret that starts in the host and runs past its end (https://.=postgres://u:p@db: its "://" ended the
			// host early) ends the host where it starts; the rest is redacted as a path, behind a "/".
			tail := base[m[1]:]
			if cut := secretCut(host, tail); cut >= 0 {
				host, rest = host[:cut], r.redactPath("/"+host[cut:]+tail)
			} else if strings.HasPrefix(tail, `\`) {
				// A path that starts with a backslash (host\path) keeps it literal, so a second pass
				// finds the same host.
				rest = `\` + r.redactPath(tail[1:])
			} else {
				rest = r.redactPath(tail)
			}
		}
		base = scheme
		if hadUser {
			base += "[secret:userinfo]@"
		}
		base += keepAuthority(host + rest)
	} else {
		base = r.redactPath(base)
	}
	if !hasQ {
		return base
	}
	return base + "?" + r.redactQuery(query, isLinkAddress(u[:len(u)-len(query)-1]))
}

// redactPath redacts a URL path (algorithms.md 8.2). Carried secrets and the secret patterns first run over the whole path, since they
// can span "/": as sent and leniently decoded (scanPathSecrets). Then each segment is decoded leniently
// (lenientDecode), scanned with every detector (secrets, PII, then customer patterns, 8.6a), and written as
// encodeURIComponent of the result when that changed it, else kept as sent. Last, customer-pattern matches that span
// "/" are pseudonymised over the joined path, decoded. The masker runs the same steps.
func (r *Redactor) redactPath(path string) string { return r.redactPathOf(path, false) }

// redactPathOf is redactPath for what stands after another part of a URL. link: that says that the URL lets whoever has it
// in.
func (r *Redactor) redactPathOf(path string, link bool) string {
	// The pattern cost bound (8.6a) is judged on the path as sent, before re-encoding can grow it; the leading "/" is
	// kept so the marker never joins the host.
	if len(r.patterns) > 0 && r.pseudonymize && len(path) > patternMaxCodePoints && utf8.RuneCountInString(path) > patternMaxCodePoints {
		if strings.HasPrefix(path, "/") {
			return "/[redacted:too_long]"
		}
		return "[redacted:too_long]"
	}
	path = scanPathSecrets(r.carriedInPath(path))
	tokens := linkTokensOfPath(path, link)
	for _, m := range tokens {
		r.carry(lenientDecode(path[m[0]:m[1]]), "[secret:token]", "")
	}
	segs := strings.Split(replaceRanges(path, tokens, "[secret:token]"), "/")
	for i, seg := range segs {
		d := lenientDecode(seg)
		if out := r.ScanString(d); out != d {
			segs[i] = encodeURIComponent(out)
		}
	}
	// Then customer-pattern matches that span "/" (a match inside one segment was handled above, on decoded text).
	return r.scanSpanningPatterns(strings.Join(segs, "/"))
}

// keepAuthority writes each "@" before the first "/" as %40 (8.2): redaction can swallow the "/" that ended the
// authority (h.io\Bearer abcdefgh/ijkl@x.io), and a second pass must not then read the text before an "@" as userinfo.
func keepAuthority(rest string) string {
	head := rest
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		head = rest[:i]
	}
	if !strings.Contains(head, "@") {
		return rest
	}
	return strings.ReplaceAll(head, "@", "%40") + rest[len(head):]
}

var (
	pseudonymLocal  = regexp.MustCompile(`[^A-Za-z0-9._%+\x{c0}-\x{d6}\x{d8}-\x{f6}\x{f8}-\x{52f}\x{1e00}-\x{1eff}-][a-z2-7]{8}$`)
	notAName        = regexp.MustCompile(`[\x00-\x20\x7f]`)
	beforePseudonym = regexp.MustCompile(`(?i)^(?:bearer[ \t]+|basic +|hooks/catch/[0-9]+/)`)
)

// endsInPseudonym reports whether a secret match s[start:end] ends in an email pseudonym's local part (its 8 letters,
// then "@example.net", maybe written "%40example.net"). Such a match is kept, in every mode (2.5, 8.2):
// the raw value was an email the token pattern did not reach ("Bearer bob@x.io" records as
// "Bearer q3i25tqc@example.net"), and in replay the app may send that pseudonym back. "Basic " and "hooks/catch/1234/" can
// stand before one too. The character before the 8
// letters is one the email pattern would not have taken into the local part, and the token is at most 14 characters;
// the email step then pseudonymises the kept letters.
func endsInPseudonym(s string, start, end int) bool {
	after := s[end:]
	return (strings.HasPrefix(after, "@example.net") || strings.HasPrefix(after, "%40example.net")) && end-start > 8 && pseudonymLocal.MatchString(s[max(start, end-12):end]) &&
		len(beforePseudonym.ReplaceAllString(s[start:end], "")) <= 14
}

// secretRanges is where a secret pattern matches s, without the matches that end in a pseudonym's local
// part. likelySecrets says whether it is worth trying.
func secretRanges(p secretPattern, s string) [][2]int {
	var out [][2]int
	for _, l := range p.re.FindAllStringIndex(s, -1) {
		if p.is != nil && !p.is(s, l[0], l[1]) {
			continue
		}
		if !endsInPseudonym(s, l[0], l[1]) {
			out = append(out, [2]int{l[0], l[1]})
		}
	}
	return out
}

// scanSecrets applies only the secret patterns of 8.2.
func scanSecrets(s string) string { return scanSecretsOf(s, "") }

// scanSecretsOf is scanSecrets with only the pattern named only, or all of them when only is "". Text with a "\" is
// read twice, as written and with one level of JSON escapes decoded, and what either reading finds is replaced: a key
// after a "\n" has no word boundary as written, and a password holding a "\n" would be cut short decoded.
func scanSecretsOf(s, only string) string {
	if utf8.RuneCountInString(s) < 6 {
		return s
	}
	d := unescapeIfNeeded(s)
	likely := func() uint32 {
		if d == nil {
			return likelySecrets(s)
		}
		return likelySecrets(s) | likelySecrets(d.text)
	}
	may := likely()
	for i, p := range secretPatterns {
		if may&(1<<i) == 0 || only != "" && p.name != only {
			continue
		}
		found := secretRanges(p, s)
		if d != nil {
			for _, m := range secretRanges(p, d.text) {
				found = append(found, [2]int{d.rawAt(m[0]), d.rawAt(m[1])})
			}
		}
		if len(found) == 0 {
			continue
		}
		s = replaceRanges(s, found, "[secret:"+p.name+"]")
		if d != nil {
			d = jsonUnescape(s)
		}
		may = likely()
	}
	return s
}

// scanPathSecrets runs the secret patterns over a whole URL path, as sent and leniently decoded. A match in the
// decoded path counts when it holds a "/" the sender wrote, or widens a match in the path as sent; any other is left
// to its segment.
func scanPathSecrets(path string) string {
	if utf8.RuneCountInString(path) < 6 {
		return path
	}
	decode := func() *decoded { // again only after a replacement
		if !strings.Contains(path, "%") {
			return nil
		}
		return lenientDecodeMap(path)
	}
	d := decode()
	likely := func() uint32 {
		if d == nil {
			return likelySecrets(path)
		}
		return likelySecrets(path) | likelySecrets(d.text)
	}
	may := likely()
	for i, p := range secretPatterns {
		if may&(1<<i) == 0 {
			continue
		}
		found := secretRanges(p, path)
		if d != nil {
			sent, k := len(found), 0
			for _, m := range secretRanges(p, d.text) {
				from, to := d.rawAt(m[0]), d.rawAt(m[1])
				for k < sent && found[k][1] <= from {
					k++
				}
				if (k < sent && found[k][0] < to) || strings.Contains(path[from:to], "/") {
					found = append(found, [2]int{from, to})
				}
			}
		}
		if len(found) > 0 {
			path = replaceRanges(path, found, "[secret:"+p.name+"]")
			d = decode()
			may = likely()
		}
	}
	var passwords [][2]int
	for _, p := range (&Redactor{}).findPairs(path, true) {
		passwords = append(passwords, [2]int{p.from, p.to})
	}
	return replaceRanges(path, passwords, "[secret:password]")
}

// replaceRanges merges overlapping ranges (sorted in place) and replaces each with marker.
func replaceRanges(s string, ranges [][2]int, marker string) string {
	sort.SliceStable(ranges, func(i, j int) bool { return ranges[i][0] < ranges[j][0] })
	var merged []replacement
	for _, g := range ranges {
		if n := len(merged); n > 0 && g[0] < merged[n-1].to {
			merged[n-1].to = max(merged[n-1].to, g[1])
		} else {
			merged = append(merged, replacement{g[0], g[1], marker})
		}
	}
	return splice(s, merged)
}

// replacement puts text in the place of s[from:to].
type replacement struct {
	from, to int
	text     string
}

// splice makes the replacements, which must not overlap.
func splice(s string, found []replacement) string {
	if len(found) == 0 {
		return s
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].from < found[j].from })
	var b strings.Builder
	last := 0
	for _, f := range found {
		b.WriteString(s[last:f.from])
		b.WriteString(f.text)
		last = f.to
	}
	b.WriteString(s[last:])
	return b.String()
}

// customTarget is a custom call's target (CallDependency, algorithms.md section 2 "Custom call targets"), at export with
// this mode's redactor. The caller's target is a free-text label (replay never matches on it), so where it is ambiguous
// it loses text: after the private key and bearer patterns, secret name=value pairs, userinfo and any query are cut,
// and the rest is scanned like any string (8.2).
func (r *Redactor) customTarget(t string) string {
	// The private key and bearer patterns first: a later step could otherwise take the word that marks a key or token
	// ("-----BEGIN", "Bearer"). Only they: a connection string run first would end at a quote and hide the rest.
	t = scanSecretsOf(scanSecretsOf(t, "private_key"), "bearer_token")
	t = replaceBareUserinfo(replaceURLUserinfo(r.cutSecretPairs(t)))
	// The cut comes after both userinfo steps, since a password can hold a "?" or "#".
	if q := strings.IndexAny(t, "?#"); q >= 0 {
		t = t[:q]
	}
	return r.ScanString(t)
}

const userinfoMarker = "[secret:userinfo]"

func isStop(c byte) bool { return c <= 0x20 || c == 0x7f }

// runEnd is the end of the run holding i: a run is a longest piece with no character from U+0000 to U+0020 or U+007F.
func runEnd(t string, i int) int {
	for i < len(t) && !isStop(t[i]) {
		i++
	}
	return i
}

// isPort reports whether the ":" at i starts a port (1 to 5 digits, then "/" or the end of the run), not a password.
func isPort(t string, i, end int) bool {
	j := i + 1
	for j < end && j-i <= 6 && t[j] >= '0' && t[j] <= '9' {
		j++
	}
	n := j - i - 1
	return n >= 1 && n <= 5 && (j == end || t[j] == '/')
}

func isPairName(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("_.-[]", c) >= 0
}

// cutSecretPairs cuts a target at the first name=value whose name is a secret (8.1, query names too): everything after
// the separator becomes the marker, since where a value ends depends on the dialect. The separator is "=", "%3D", or
// ":" followed by a space, a tab or a quote. When the name itself may be part of a password (user:my-token=x@host), the
// whole target goes.
func (r *Redactor) cutSecretPairs(t string) string {
	for i := 0; i < len(t); i++ {
		after := i + 1
		switch t[i] {
		case '%':
			if i+2 >= len(t) || t[i+1] != '3' || t[i+2]|0x20 != 'd' {
				continue
			}
			after = i + 3
		case ':':
			if after >= len(t) || strings.IndexByte(" \t\"'", t[after]) < 0 {
				continue
			}
		case '=':
		default:
			continue
		}
		e := i
		for e > 0 && isStop(t[e-1]) {
			e--
		}
		if e > 0 && (t[e-1] == '"' || t[e-1] == '\'') {
			e--
		}
		b := e
		for b > 0 && isPairName(t[b-1]) {
			b--
		}
		name := t[b:e]
		if name == "" || !isSecretName(name) && (t[i] == ':' || !secretQueryNames[normName(name)]) {
			i = after - 1
			continue
		}
		start := b
		for start > 0 && !isStop(t[start-1]) {
			start--
		}
		if strings.Contains(t[after:runEnd(t, after)], "@") {
			for k := start; k < b; k++ {
				if t[k] == ':' && !strings.HasPrefix(t[k:], "://") && !isPort(t, k, b) {
					return userinfoMarker
				}
			}
		}
		return t[:after] + r.SecretMarker(name)
	}
	return t
}

// replaceURLUserinfo replaces the userinfo of each "://": up to the last "@" before a "/". A colon that is not a
// port's, before the first "/", "?" or "#", may start a password holding one of those, so the userinfo then runs to the
// last "@" of the run.
func replaceURLUserinfo(t string) string {
	var out strings.Builder
	last, end, lastAt := 0, -1, -1
	for j := 0; ; {
		n := strings.Index(t[j:], "://")
		if n < 0 {
			break
		}
		from := j + n + 3
		if from > end {
			end = runEnd(t, from)
			if lastAt = strings.LastIndexByte(t[from:end], '@'); lastAt >= 0 {
				lastAt += from
			}
		}
		at, k, colon := -1, from, false
		for ; k < end && t[k] != '/' && t[k] != '?' && t[k] != '#'; k++ {
			if t[k] == ':' && !isPort(t, k, end) {
				colon = true
			} else if t[k] == '@' {
				at = k
			}
		}
		for ; k < end && t[k] != '/'; k++ {
			if t[k] == '@' {
				at = k
			}
		}
		if colon && lastAt >= from {
			at = lastAt
		}
		if at >= 0 {
			out.WriteString(t[last:from] + userinfoMarker)
			last, k = at, at
		}
		j = k
	}
	return out.String() + t[last:]
}

// replaceBareUserinfo replaces bare userinfo (user:password@ with no scheme): in each run, from the first piece (after
// the run's start or a "/") that reads as user:password to the run's last "@". When such a piece starts a run that
// follows a space or control character, everything from the start of the target goes, so a detector match holding a
// space (a spaced card number) can't keep its head.
func replaceBareUserinfo(t string) string {
	var out strings.Builder
	last := 0
	for start := 0; start < len(t); {
		if isStop(t[start]) {
			start++
			continue
		}
		end := runEnd(t, start)
		at := start + strings.LastIndexByte(t[start:end], '@') // before start when there is none
		for p := start; p < at; {
			if strings.HasPrefix(t[p:], userinfoMarker+"@") {
				p += len(userinfoMarker) + 1
			}
			k := p
			for k < at && strings.IndexByte("/?#:", t[k]) < 0 {
				k++
			}
			if k >= at {
				break
			}
			if t[k] == ':' && !strings.HasPrefix(t[k:], "://") && !isPort(t, k, end) {
				if p == start && start > 0 {
					out.Reset()
				} else {
					out.WriteString(t[last:p])
				}
				out.WriteString(userinfoMarker)
				last = at
				break
			}
			slash := strings.IndexByte(t[k:end], '/')
			if slash < 0 {
				break
			}
			p = k + slash + 1
		}
		start = end
	}
	return out.String() + t[last:]
}

// secretCut is where in host a secret match starts that runs past the host's end, or -1 (8.2). Each secret pattern
// is run over host + tail as sent; the earliest such start wins. A match inside the host alone is left, unless the
// host has a space or control character (then it is no name).
func secretCut(host, tail string) int {
	s := host + tail
	name := !notAName.MatchString(host)
	cut := -1
	likely := likelySecrets(s)
	for i, p := range secretPatterns {
		if likely&(1<<i) == 0 {
			continue
		}
		for _, l := range secretRanges(p, s) {
			if l[0] >= len(host) {
				break
			}
			if (l[1] > len(host) || !name) && (cut < 0 || l[0] < cut) {
				cut = l[0]
			}
		}
	}
	return cut
}

// lenientDecode percent-decodes a path segment (8.2) without giving up on a bad escape: each run of %XX escapes is
// decoded one UTF-8 sequence at a time (the lead byte gives the length; the sequence must be valid UTF-8), and an
// escape that starts no valid sequence stays as its three characters.
func lenientDecode(seg string) string {
	if !strings.Contains(seg, "%") {
		return seg
	}
	return lenientDecodeMap(seg).text
}

func lenientDecodeMap(seg string) *decoded {
	d := newDecoded()
	var b strings.Builder
	last := 0 // raw offset not yet copied
	for i := 0; i < len(seg); {
		first, ok := percentByte(seg, i)
		if !ok {
			i++
			continue
		}
		var buf [4]byte
		buf[0] = first
		n := utf8SeqLen(first)
		for k := 1; k < n; k++ {
			if buf[k], ok = percentByte(seg, i+3*k); !ok {
				n = 0
			}
		}
		if n == 0 || !utf8.Valid(buf[:n]) {
			i += 3
			continue
		}
		d.piece(&b, seg[last:i], i, string(buf[:n]), i+3*n)
		i += 3 * n
		last = i
	}
	b.WriteString(seg[last:])
	d.text = b.String()
	return d
}

// percentByte is the byte of the %XX escape at s[i:], if there is one.
func percentByte(s string, i int) (byte, bool) {
	if i+3 > len(s) || s[i] != '%' {
		return 0, false
	}
	h, ok1 := hexVal(s[i+1])
	l, ok2 := hexVal(s[i+2])
	return h<<4 | l, ok1 && ok2
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// decoded is text decoded one level, with where each piece came from: dec and raw hold the decoded and the raw offset
// of the start of every escape and of the text after it, so they grow with the escapes, not with the text.
type decoded struct {
	text     string
	dec, raw []int
}

func newDecoded() *decoded { return &decoded{dec: []int{0}, raw: []int{0}} }

// piece appends the text before an escape and what the escape, at raw offsets from to to, decodes to.
func (d *decoded) piece(b *strings.Builder, before string, from int, c string, to int) {
	b.WriteString(before)
	d.dec, d.raw = append(d.dec, b.Len(), b.Len()+len(c)), append(d.raw, from, to)
	b.WriteString(c)
}

// rawAt is the raw offset where decoded offset i starts (and so where the character before it ends).
func (d *decoded) rawAt(i int) int {
	k := sort.Search(len(d.dec), func(k int) bool { return d.dec[k] > i }) - 1
	return d.raw[k] + i - d.dec[k]
}

// bareBackslash reports whether decoded offset i follows a "\" that starts no escape (CORP\alice@x.io). A pseudonym
// put there could make it one (CORP\to52zxoz@example.net), so the "\" is doubled.
func (d *decoded) bareBackslash(i int) bool {
	return i > 0 && d.text[i-1] == '\\' && d.rawAt(i)-d.rawAt(i-1) == 1
}

// jsonUnescape decodes one level of JSON escapes (8.2). A lone surrogate reads as U+FFFD; anything else after a "\"
// stays as written.
func jsonUnescape(s string) *decoded {
	d := newDecoded()
	var b strings.Builder
	last := 0
	for i := 0; i+1 < len(s); {
		if s[i] != '\\' {
			next := strings.IndexByte(s[i:], '\\')
			if next < 0 {
				break
			}
			i += next
			continue
		}
		c, n := "", 2
		switch s[i+1] {
		case '"', '\\', '/':
			c = s[i+1 : i+2]
		case 'b':
			c = "\b"
		case 'f':
			c = "\f"
		case 'n':
			c = "\n"
		case 'r':
			c = "\r"
		case 't':
			c = "\t"
		case 'u':
			r, ok := unicodeEscape(s, i)
			if !ok {
				break
			}
			n = 6
			if utf16.IsSurrogate(r) {
				low, _ := unicodeEscape(s, i+6)
				if r = utf16.DecodeRune(r, low); r != utf8.RuneError {
					n = 12
				} // else lone, and what follows is read on its own
			}
			c = string(r)
		}
		if c == "" {
			i++ // not an escape: the next character can still start one
			continue
		}
		d.piece(&b, s[last:i], i, c, i+n)
		i += n
		last = i
	}
	b.WriteString(s[last:])
	d.text = b.String()
	return d
}

// unicodeEscape is the code unit of the \uXXXX escape at s[i:], if there is one.
func unicodeEscape(s string, i int) (rune, bool) {
	if i+6 > len(s) || s[i] != '\\' || s[i+1] != 'u' {
		return 0, false
	}
	var r rune
	for _, c := range []byte(s[i+2 : i+6]) {
		h, ok := hexVal(c)
		if !ok {
			return 0, false
		}
		r = r<<4 | rune(h)
	}
	return r, true
}

// unescapeIfNeeded is jsonUnescape(s), or nil when s has no "\" and so reads as written.
func unescapeIfNeeded(s string) *decoded {
	if strings.IndexByte(s, '\\') < 0 {
		return nil
	}
	return jsonUnescape(s)
}

func utf8SeqLen(c byte) int {
	switch {
	case c < 0x80:
		return 1
	case c >= 0xC2 && c <= 0xDF:
		return 2
	case c >= 0xE0 && c <= 0xEF:
		return 3
	case c >= 0xF0 && c <= 0xF4:
		return 4
	}
	return 0
}

// RedactQuery redacts a query string or form body.
func (r *Redactor) RedactQuery(qs string) string { return r.redactQuery(qs, false) }

// redactQuery is RedactQuery for the query of an address. link: that says that it lets whoever has it in, so a token among
// these is one of a link (8.2).
func (r *Redactor) redactQuery(qs string, link bool) string {
	withoutTokens := func(v string) string {
		return withoutLinkTokens(v, func(token string) string {
			r.carry(token, "[secret:token]", "")
			return "[secret:token]"
		})
	}
	// What nothing was taken from stays as it was sent, whatever its escapes: JSON under a form's type is no form. The
	// masker writes every part one way, since clients differ (2.5).
	written := func(was, dec, out string) string {
		if out == dec && !r.masking {
			return was
		}
		return encodeURIComponent(out)
	}
	parts := strings.Split(qs, "&")
	for i, part := range parts {
		rawName, rawVal, hasEq := strings.Cut(part, "=")
		if !hasEq {
			dec, ok := strictUnquote(strings.ReplaceAll(part, "+", " "))
			if !ok {
				parts[i] = "%5Bundecodable%5D"
				continue
			}
			own := dec
			if link {
				own = withoutTokens(dec)
			}
			parts[i] = written(part, dec, r.ScanString(own))
			continue
		}
		name, ok1 := strictUnquote(strings.ReplaceAll(rawName, "+", " "))
		val, ok2 := strictUnquote(strings.ReplaceAll(rawVal, "+", " "))
		if !ok1 {
			// An undecodable name may still hold encoded data (alice%40x.com%ZZ): replaced whole.
			parts[i] = "%5Bundecodable%5D=[secret:undecodable]"
			continue
		}
		// Names can carry data too (?filter[alice@x.com]=1): scanned like object keys; the rules use the original.
		outName := written(rawName, name, r.ScanString(name))
		switch {
		case !ok2:
			parts[i] = outName + "=[secret:undecodable]"
		case r.extraSecretQuery[name] || isSecretField(name, val, nil) || secretQueryNames[normName(name)]:
			if unset(val) {
				parts[i] = outName + "=" + written(rawVal, val, val)
				continue
			}
			marker := r.SecretMarker(name)
			r.carry(val, marker, name)
			parts[i] = outName + "=" + encodeURIComponent(marker)
		default:
			own := val
			var inLink bool
			if inLink, link = judgeParameter(name, val, link); inLink {
				own = withoutTokens(val)
			}
			parts[i] = outName + "=" + written(rawVal, val, jsString(r.RedactField(name, own, false)))
		}
	}
	return strings.Join(parts, "&")
}

// RedactBody redacts a body by media type (algorithms.md 8.3). It returns the body or a reason it was dropped.
func (r *Redactor) RedactBody(body []byte, contentType string, truncated bool) (out []byte, dropped string) {
	return r.RedactEncodedBody(body, contentType, "", truncated)
}

// RedactEncodedBody is RedactBody for a body sent with a content-encoding: it is decoded first (gzip, deflate,
// brotli) and the decoded body is redacted.
func (r *Redactor) RedactEncodedBody(body []byte, contentType, contentEncoding string, truncated bool) (out []byte, dropped string) {
	if len(body) == 0 {
		return []byte{}, ""
	}
	if r.PatternsInvalid {
		return nil, "invalid_policy_pattern"
	}
	defer func() {
		if recover() != nil {
			out, dropped = nil, "unparseable"
		}
	}()
	if enc := strings.ToLower(strings.TrimSpace(contentEncoding)); enc != "" && enc != "identity" {
		if truncated {
			return nil, "truncated"
		}
		decoded, why := decodeContent(body, enc)
		if why != "" {
			return nil, why
		}
		body = decoded
	}
	mt := mediaType(contentType)
	form := mt == "application/x-www-form-urlencoded"
	if (form || mt == "" || strings.HasPrefix(mt, "text/")) && bytes.IndexByte(body, 0) >= 0 {
		return nil, "binary" // UTF-16, say: no pattern reads it
	}
	switch {
	case isJSONType(mt):
		if truncated {
			return nil, "truncated"
		}
		v, err := parseJSON([]byte(trimJSONLead(string(body))))
		if err != nil || !utf8.Valid(body) { // in another charset
			return nil, "unparseable"
		}
		return []byte(jsonString(r.RedactJSON(v))), ""
	case form:
		if truncated {
			return nil, "truncated"
		}
		s := decodeUTF8(body)
		if v, ok := jsonText(trimJSONLead(s)); ok { // curl -d sends JSON so
			return []byte(rewritten(s, v, r.RedactJSON)), ""
		}
		return []byte(r.RedactQuery(s)), ""
	case strings.HasPrefix(mt, "text/") || mt == "":
		if !utf8.Valid(body) && mt == "" {
			return nil, "binary"
		}
		s := decodeUTF8(body)
		t := trimJSONLead(s)
		if strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
			v, err := parseJSON([]byte(t))
			if err == nil {
				return []byte(jsonString(r.RedactJSON(v))), ""
			}
			if errors.Is(err, errTooDeep) {
				return nil, "unparseable"
			}
			// Not JSON: scan as text. Cut, it may well be JSON, whose field names no text rule reads.
			if truncated {
				return nil, "truncated"
			}
		}
		if truncated {
			// The cut can fall inside a token or an address no detector would then match: drop the last piece.
			var ok bool
			if s, ok = dropCutTail(s); !ok {
				return nil, "truncated"
			}
		}
		return []byte(r.redactFields(s, mt, truncated)), ""
	}
	return nil, "unsupported_content_type"
}

// decodeUTF8 is a body as text, as JavaScript's TextDecoder reads it: one U+FFFD in place of each longest start of a
// character that does not go on, and of each byte that starts none.
func decodeUTF8(body []byte) string {
	if utf8.Valid(body) {
		return string(body)
	}
	var out strings.Builder
	for i := 0; i < len(body); {
		if c, size := utf8.DecodeRune(body[i:]); c != utf8.RuneError || size > 1 {
			out.Write(body[i : i+size])
			i += size
			continue
		}
		out.WriteRune(utf8.RuneError)
		low, high := byte(0x80), byte(0xBF) // of the second byte
		switch body[i] {
		case 0xE0:
			low = 0xA0
		case 0xED:
			high = 0x9F
		case 0xF0:
			low = 0x90
		case 0xF4:
			high = 0x8F
		}
		n := utf8SeqLen(body[i])
		for i, n = i+1, n-1; n > 0 && i < len(body) && body[i] >= low && body[i] <= high; i, n = i+1, n-1 {
			low, high = 0x80, 0xBF
		}
	}
	return out.String()
}

// redactFields redacts a text whose type says where its fields are (8.3): those that a name rules, then what stands
// between them.
func (r *Redactor) redactFields(s, mt string, cut bool) string {
	byName := func(name, value string, beside *besides) string {
		if !isSecretField(name, value, beside) {
			return jsString(r.redactField(name, value, false, beside))
		}
		if unset(value) {
			return value
		}
		// A marker for each cell names the word that makes the column a secret (8.2): its whole name in every row would make
		// a long record of a short one.
		marker := textMarker(name)
		if beside == nil {
			marker = r.SecretMarker(name)
		}
		r.carry(value, marker, name)
		return marker
	}
	var fields []replacement
	switch mt {
	case "", "text/xml", "text/html":
		s = stripXMLSecrets(s, cut)
		fields = inputValues(s, cut, byName)
	case "text/csv", "text/tab-separated-values":
		fields = namedCells(s, mt != "text/csv", byName, r.ScanString)
	}
	var out strings.Builder
	last := 0
	for _, f := range fields {
		out.WriteString(r.ScanString(s[last:f.from]))
		out.WriteString(f.text)
		last = f.to
	}
	out.WriteString(r.ScanString(s[last:]))
	return out.String()
}

// cutTailMax is the longest last piece dropped from a cut text body, in characters (8.3).
const cutTailMax = 4096

// dropCutTail is a cut text body up to its last space, quote, comma, semicolon or angle bracket; ok is false when none
// is near the end. A card or phone number holds spaces, so a run of digits and number punctuation left at the end goes
// too; what of it continues a word stays, since a token without its last digits matches no detector.
func dropCutTail(s string) (string, bool) {
	for i, n := len(s), 0; i > 0 && n < cutTailMax; n++ {
		c, size := utf8.DecodeLastRuneInString(s[:i])
		if c < utf8.RuneSelf && strings.IndexByte(" \t\n\r\f\"'<>,;", byte(c)) >= 0 {
			s = s[:i]
			run := len(strings.TrimRight(s, " ().+-0123456789"))
			if run > 0 && (isASCIILetter(s[run-1]) || s[run-1] == '_' || s[run-1] == '/') {
				if sp := strings.IndexByte(s[run:], ' '); sp >= 0 {
					run += sp
				} else {
					run = len(s)
				}
			}
			if strings.ContainsAny(s[run:], "0123456789") {
				s = s[:run]
			}
			// "Key (col)=(value" without its ")": no field rule would see the value.
			if d := strings.LastIndex(s, ")=("); d >= 0 && !strings.Contains(s[d+3:], ")") {
				s = s[:d+3]
			}
			return s, true
		}
		i -= size
	}
	return "", false
}

func isSecretElement(name string) bool { return isSecretName(name[strings.LastIndex(name, ":")+1:]) }

// trimJSONLead takes off what JavaScript's trimStart does (8.3): JSON may start after it, but the parser refuses most of
// it, a byte order mark for one.
func trimJSONLead(s string) string {
	return strings.TrimLeft(s, "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff")
}

func isASCIILetter(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' }

// xmlSections are the sections an element's text can hold: what stands in them is text too, or is not shown.
var xmlSections = [][2]string{{"<![CDATA[", "]]>"}, {"<!--", "-->"}}

// xmlContentEnd is the "<" that ends an element's content, past CDATA sections and comments, or len(s) when only the
// end of the text does. after keeps where each section led: one ">" of a long run after the other must not read the
// rest of it again.
//
// closes is the last place each kind of section was found to end: a later search that starts before it (or after nothing
// was found, len(s)) has the same answer.
func xmlContentEnd(s string, from int, after map[int]int, closes *[2]int) int {
	var seen []int
	find := func(i int) int {
		if n := strings.IndexByte(s[i:], '<'); n >= 0 {
			return i + n
		}
		return len(s)
	}
	i := find(from)
walk:
	for i < len(s) {
		if known, ok := after[i]; ok {
			i = known
			break
		}
		for kind, x := range xmlSections {
			if !strings.HasPrefix(s[i:], x[0]) {
				continue
			}
			seen = append(seen, i)
			body := i + len(x[0])
			if closes[kind] < body {
				closes[kind] = len(s)
				if n := strings.Index(s[body:], x[1]); n >= 0 {
					closes[kind] = body + n
				}
			}
			i = find(min(len(s), closes[kind]+3))
			continue walk
		}
		break
	}
	for _, x := range seen {
		after[x] = i
	}
	return i
}

// stripXMLSecrets replaces the content of <name ...>content</name> elements named like secrets, which may hold CDATA
// sections and comments. It is tried at every "<": after "<a <password>" the inner tag counts. The next ">", the "<"
// that ends the content after it, how far back attributes may start and whether the content is short enough are worked
// out once for each ">", so many "<" before one ">" stay cheap.
//
// cut: the text is the start of a longer one, so an element whose content runs to the end (or to the "<" of a lost
// closing tag) loses it too, whatever its length.
func stripXMLSecrets(s string, cut bool) string {
	var b strings.Builder
	last, end, next, attrsFrom, shortText, sections := 0, -1, -1, 0, false, false
	after, closes := map[int]int{}, [2]int{}
	for i := 0; i < len(s); i++ {
		n := strings.IndexByte(s[i:], '<')
		if n < 0 {
			break
		}
		i += n
		if end < i {
			if n = strings.IndexByte(s[i:], '>'); n < 0 {
				break
			}
			end = i + n
			first := strings.IndexByte(s[end:], '<')
			if first < 0 && !cut {
				break
			}
			next = xmlContentEnd(s, end, after, &closes)
			sections = first >= 0 && next != end+first
			attrsFrom = end
			for k := 0; k < 513 && attrsFrom > i; k++ {
				_, size := utf8.DecodeLastRuneInString(s[i:attrsFrom])
				attrsFrom -= size
			}
			shortText = next-end-1 <= 4*4096 && utf8.RuneCountInString(s[end+1:next]) <= 4096
			// With no closing tag where the content ends, no "<" before this ">" starts an element: go on after it.
			if (!shortText || !strings.HasPrefix(s[next:], "</")) && (!cut || next < len(s)-1) {
				i = end + first - 1
				continue
			}
		}
		name := i + 1
		for n := 0; name < end && n <= 64 && (s[name] == '_' || s[name] >= utf8.RuneSelf || isASCIILetter(s[name]) || n > 0 && ('0' <= s[name] && s[name] <= '9' || strings.IndexByte(".:-", s[name]) >= 0)); n++ {
			_, size := utf8.DecodeRuneInString(s[name:])
			name += size
		}
		closing := s[i+1 : name]
		if closing == "" || name < end && strings.IndexByte("\t\n\f\r ", s[name]) < 0 || name < attrsFrom {
			continue
		}
		secret := isSecretElement(closing)
		if cut && secret && next >= len(s)-1 {
			return b.String() + s[last:end+1] + "[secret:" + asciiLower(closing) + "]"
		}
		if !shortText || !strings.HasPrefix(s[next:], "</"+closing+">") {
			continue
		}
		if secret {
			b.WriteString(s[last : end+1])
			b.WriteString("[secret:" + asciiLower(closing) + "]")
			last = next
		} else if sections { // they can hold elements of their own (SOAP bodies)
			continue
		}
		i = next + len("</"+closing+">") - 1
	}
	return b.String() + s[last:]
}

var errInvalidPattern = errors.New("invalid_policy_pattern")

// RedactSQLParams maps parameters to columns and redacts each (algorithms.md 8.1).
func (r *Redactor) RedactSQLParams(sql string, params any) any {
	switch x := params.(type) {
	case nil:
		return nil
	case *Object:
		out := &Object{Vals: map[string]any{}}
		if len(x.Keys) == 0 {
			return out
		}
		columns := columnsOf(sql, -1)
		at, values := make([]sqlParam, len(x.Keys)), make([]any, len(x.Keys))
		for i, k := range x.Keys {
			v := x.Vals[k]
			p := r.paramFor(columns.named[k], v)
			if p.column == "" || !r.columnRules(p.column, v, nil) && r.ownNameRules(k, v, columns.named[k]) {
				p = sqlParam{column: k, level: p.level}
			}
			at[i], values[i] = p, v
		}
		for i, v := range r.redactParams(values, at, nil) {
			out.Set(x.Keys[i], v)
		}
		return out
	case []any:
		if len(x) == 0 {
			return x
		}
		columns := columnsOf(sql, len(x))
		if columns.copied != nil {
			return r.redactBulk(x, columns.copied)
		}
		at := make([]sqlParam, len(x))
		for i, v := range x {
			at[i] = r.paramFor(columns.positional[i], v)
		}
		return r.redactParams(x, at, columns.lists)
	}
	return r.RedactJSON(params)
}

// ownNameRules reports whether the name of a parameter says more than its column, whose name says nothing: a secret's always
// does, any other when a function gets the value.
func (r *Redactor) ownNameRules(name string, v any, params []sqlParam) bool {
	if slices.ContainsFunc(params, func(p sqlParam) bool { return p.level != sqlPlain }) {
		return r.columnRules(name, v, nil)
	}
	return isSecretField(name, v, noCodes)
}

// noCodes: beside a message no "code" is a secret.
var noCodes = &besides{looked: true, never: true}

// paramFor is, of the columns that a placeholder is given to, the last one whose name says what the value is (a "code" says
// less than any other), or else that names a field or its value, or else that gets the value as it is, or else the last.
func (r *Redactor) paramFor(params []sqlParam, v any) sqlParam {
	switch len(params) {
	case 0:
		return sqlParam{}
	case 1:
		return params[0]
	}
	saysMost := func() sqlParam {
		for _, says := range []func(sqlParam) bool{
			func(p sqlParam) bool { return p.column != "" && r.columnRules(p.column, v, noCodes) },
			func(p sqlParam) bool { return p.column != "" && r.columnRules(p.column, v, nil) },
			func(p sqlParam) bool { return holdsNamed(p.column) || slices.Contains(namingKeys, normName(p.column)) },
			func(p sqlParam) bool { return p.level == sqlPlain },
		} {
			for _, p := range slices.Backward(params) {
				if says(p) {
					return p
				}
			}
		}
		return params[len(params)-1]
	}
	param := saysMost()
	// sha256($1) and left($1, 8): what is hashed anywhere can be a password.
	if param.level != sqlPlain && slices.ContainsFunc(params, func(p sqlParam) bool { return p.level == sqlHashed }) {
		param.level = sqlHashed
	}
	return param
}

// columnRules reports whether a column's name says what the value is.
func (r *Redactor) columnRules(column string, v any, beside *besides) bool {
	extra := r.extraColumns[normName(column)]
	return isSecretField(column, v, beside) || r.kindOf(column, v, extra, beside) != ""
}

// redactParams redacts the values of placeholders. What stands beside one is in its row; outside of rows it can be any
// value of the statement.
func (r *Redactor) redactParams(values []any, at []sqlParam, lists map[int][]string) []any {
	rows := map[int][]int{} // the places of each row's values
	for i, p := range at {
		rows[p.row] = append(rows[p.row], i)
	}
	out := make([]any, len(values))
	for row, own := range rows {
		if at[own[0]].unnested {
			r.redactLists(values, at, own, out)
			continue
		}
		group := own
		if row == 0 {
			group = make([]int, len(at))
			for i := range at {
				group[i] = i
			}
		}
		columns := make([]string, len(group))
		for i, k := range group {
			columns[i] = at[k].column
		}
		beside := &besides{names: columns}
		naming, field := namedField(columns, func(i int) any { return values[group[i]] }, func(i int) bool { return r.extraColumns[normName(columns[i])] })
		if naming >= 0 {
			naming = group[naming]
		}
		for _, i := range own {
			var done bool
			if out[i], done = r.redactNamed(naming, field, i, at[i].column, at[i].column, values[i]); done {
				continue
			}
			if list, ok := values[i].([]any); ok && lists[i] != nil {
				out[i] = r.redactBulk(list, lists[i])
			} else {
				out[i] = r.redactParam(values[i], at[i], beside)
			}
		}
	}
	return out
}

// redactLists redacts the values of columns, a list for each, at the places of into out. What stands at the same place of the
// lists is a row.
func (r *Redactor) redactLists(values []any, at []sqlParam, of []int, out []any) {
	redactRow := func(of []int, value func(i int) any, set func(i int, v any)) {
		row, columns := make([]any, len(of)), make([]sqlParam, len(of))
		for k, i := range of {
			row[k], columns[k] = value(i), at[i]
			columns[k].unnested = false
		}
		for k, v := range r.redactParams(row, columns, nil) {
			set(of[k], v)
		}
	}
	var lists, others []int
	longest := 0
	for _, i := range of {
		if list, ok := values[i].([]any); ok {
			lists, longest = append(lists, i), max(longest, len(list))
			out[i] = make([]any, 0, len(list))
		} else {
			others = append(others, i)
		}
	}
	redactRow(others, func(i int) any { return values[i] }, func(i int, v any) { out[i] = v })
	for place := range longest {
		var row []int
		for _, i := range lists {
			if place < len(values[i].([]any)) {
				row = append(row, i)
			}
		}
		redactRow(row, func(i int) any { return values[i].([]any)[place] }, func(i int, v any) { out[i] = append(out[i].([]any), v) })
	}
}

// redactBulk redacts rows that are one value, "INSERT INTO t (a, b) VALUES ?" with a list of lists, or the values of one, of
// which any can be a list: VALUES (?).
func (r *Redactor) redactBulk(value []any, columns []string) []any {
	row := func(values []any) []any {
		at := make([]sqlParam, len(values))
		for i := range min(len(values), len(columns)) {
			at[i].column = columns[i]
		}
		return r.redactParams(values, at, nil)
	}
	isValue := func(v any) bool { _, ok := v.([]any); return !ok }
	if len(value) == 0 || slices.ContainsFunc(value, isValue) {
		return row(value)
	}
	out := make([]any, len(value))
	for i, v := range value {
		out[i] = row(v.([]any))
	}
	return out
}

func (r *Redactor) redactParam(v any, p sqlParam, beside *besides) any {
	// A name that says nothing says so of the column's values, not of what a function makes one from.
	if p.column != "" && (p.level == sqlPlain || r.columnRules(p.column, v, beside)) {
		return r.redactField(p.column, v, r.extraColumns[normName(p.column)], beside)
	}
	if a, ok := v.([]any); ok {
		out := make([]any, len(a))
		for i, e := range a {
			out[i] = r.redactParam(e, p, beside)
		}
		return out
	}
	s, ok := v.(string)
	if s == TooLong { // StartCall's
		return s
	}
	if p.level == sqlHashed { // it can be a password
		if hidden, ok := r.applyKind("text", v, nil, nil); ok {
			return hidden
		}
	}
	// A state or an id is kept.
	if redacted := r.RedactJSON(v); !ok || redacted != v || enumish.MatchString(s) || numericRe.MatchString(s) {
		return redacted
	}
	return r.Pseudonym("text", s)
}

// redactNamed redacts one value of a row or of a statement's parameters, whose value at naming says that another one is
// that of field (namedField). ok is false for a value that is neither of the two. bare is the column without its table.
func (r *Redactor) redactNamed(naming int, field string, i int, column, bare string, v any) (out any, ok bool) {
	switch {
	case naming < 0, r.extraColumns[normName(column)]:
		return nil, false
	case i == naming:
		return r.ScanString(field), true
	case holdsNamed(bare):
		return r.RedactField(field, v, false), true
	}
	return nil, false
}

// redactColumn redacts one value of a result. A driver can give a Postgres array as its text: a PII name then applies to
// each item, as it does to a list's, so that the text stays an array the app can read in a replay.
func (r *Redactor) redactColumn(name string, v any, beside *besides) any {
	extra := r.extraColumns[normName(name)]
	s, _ := v.(string)
	if !strings.HasPrefix(s, "{") && !strings.HasPrefix(s, "[") || isSecretName(name) {
		return r.redactField(name, v, extra, beside)
	}
	kind := r.kindOf(name, v, extra, beside)
	if kind == "" {
		return r.redactField(name, v, extra, beside)
	}
	if out, ok := mapArray(s, func(item string) (string, bool) {
		red, ok := r.RedactField(name, item, extra).(string)
		return red, ok
	}); ok {
		return out
	}
	// So is JSON.
	if !extra && len(s) <= embeddedJSONMax {
		if parsed, ok := jsonText(s); ok {
			return rewritten(s, parsed, func(v any) any { return r.redactLeaves(kind, v, fieldOf(name)) })
		}
	}
	return r.redactField(name, v, extra, beside)
}

// redactLeaves applies kind to every string and number in v, which is all personal data by its column's name. A name of
// its own rules in place of that.
func (r *Redactor) redactLeaves(kind string, v any, parent field) any {
	if a, ok := v.([]any); ok {
		out := make([]any, len(a))
		for i, e := range a {
			out[i] = r.redactLeaves(kind, e, parent)
		}
		return out
	}
	o, ok := v.(*Object)
	if !ok || isTag(o) {
		if red, ok := r.applyKind(kind, v, nil, &parent); ok {
			return red
		}
		return v
	}
	out, beside := &Object{Vals: make(map[string]any, len(o.Keys))}, &besides{names: o.Keys}
	for _, k := range o.Keys {
		val, name := o.Vals[k], r.ScanString(k)
		switch {
		case isSecretField(k, val, beside):
			out.Set(name, r.secretValue(k, val))
		case r.keep[normName(k)]:
			out.Set(name, r.RedactJSON(val))
		default:
			if own := piiKindOf(k, val); own != "" {
				out.Set(name, r.redactLeaves(own, val, fieldOf(k)))
			} else {
				out.Set(name, r.redactLeaves(cmp.Or(parent.partKind(normName(k)), kind), val, parent))
			}
		}
	}
	return out
}

// RedactRows redacts SQL result rows by column name.
func (r *Redactor) RedactRows(columns []string, rows [][]any) ([][]any, error) {
	if r.PatternsInvalid {
		return nil, errInvalidPattern
	}
	out := make([][]any, len(rows))
	table, bare, beside := tablePrefix(columns), make([]string, len(columns)), &besides{names: columns}
	for i, c := range columns {
		// The value beside "token_type" is a "token_value", whatever that says.
		if bare[i] = c[table:]; isSecretName(c) && holdsNamed(bare[i]) {
			bare[i] = c
		}
	}
	pairs := slices.ContainsFunc(bare, holdsNamed)
	for i, row := range rows {
		naming, field := -1, ""
		if pairs {
			naming, field = namedField(bare, func(j int) any {
				if j < len(row) {
					return row[j]
				}
				return nil
			}, func(j int) bool { return r.extraColumns[normName(columns[j])] })
		}
		o := make([]any, len(row))
		for j, v := range row {
			name, short := "", ""
			if j < len(columns) {
				name, short = columns[j], bare[j]
			}
			var done bool
			if o[j], done = r.redactNamed(naming, field, j, name, short, v); !done {
				o[j] = r.redactColumn(name, v, beside)
			}
		}
		out[i] = o
	}
	return out, nil
}

// localKey returns the offline pseudonym key: FIDIBA_PSEUDONYM_KEY (exportable) or the public local key.
func localKey(explicitB64 string) ([]byte, string, bool) {
	if explicitB64 != "" {
		// URL-safe, with or without padding. openssl breaks a long one over lines.
		plain := strings.TrimRight(strings.NewReplacer("-", "+", "_", "/").Replace(strings.Join(strings.Fields(explicitB64), "")), "=")
		if k, err := base64.RawStdEncoding.DecodeString(plain); err == nil && len(k) >= 32 {
			return k, "env", true
		}
		say("FIDIBA_PSEUDONYM_KEY is not 32 bytes or more in base64; ignored")
	}
	return []byte("fidiba-local"), "local", false
}

// decodedMax is the largest decoded body kept (a compressed body may expand far past the capture cap).
const decodedMax = 256 << 10 // the capture cap: decoding never costs more than a plain body

// decodeContent decodes a content-encoded body within decodedMax; it returns the reason to drop it otherwise.
func decodeContent(body []byte, enc string) ([]byte, string) {
	var rd io.Reader
	switch enc {
	case "gzip", "x-gzip":
		return gunzip(body)
	case "deflate":
		// RFC 9110 says zlib-wrapped; some servers send raw deflate.
		if z, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			rd = z
		} else {
			rd = flate.NewReader(bytes.NewReader(body))
		}
	case "br":
		rd = brotli.NewReader(bytes.NewReader(body))
	default:
		return nil, "unsupported_content_encoding"
	}
	out, err := io.ReadAll(io.LimitReader(rd, decodedMax+1))
	if len(out) > decodedMax {
		return nil, "too_large"
	}
	if err != nil {
		return nil, "unparseable"
	}
	return out, ""
}

// gunzip decodes every member of a gzip body, under one cap. Zero bytes may pad the end (tar, some servers), which
// gzip.Reader takes for a broken member; anything else that starts no member fails.
func gunzip(body []byte) ([]byte, string) {
	in := bytes.NewReader(body) // a ByteReader, so each member leaves the next one unread
	g, err := gzip.NewReader(in)
	var out []byte
	for err == nil {
		g.Multistream(false)
		var part []byte
		part, err = io.ReadAll(io.LimitReader(g, int64(decodedMax+1-len(out))))
		if out = append(out, part...); len(out) > decodedMax {
			return nil, "too_large"
		}
		if err != nil {
			break
		}
		if rest := body[len(body)-in.Len():]; len(rest) == 0 || rest[0] == 0 && len(bytes.Trim(rest, "\x00")) == 0 {
			return out, ""
		}
		err = g.Reset(in)
	}
	return nil, "unparseable"
}

// encodeContent encodes a decoded recorded body again for replay; ok is false for encodings it can't produce.
func encodeContent(body []byte, enc string) ([]byte, bool) {
	var buf bytes.Buffer
	var w io.WriteCloser
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "gzip", "x-gzip":
		w = gzip.NewWriter(&buf)
	case "deflate":
		w = zlib.NewWriter(&buf)
	case "br":
		w = brotli.NewWriterLevel(&buf, brotli.BestSpeed)
	default:
		return nil, false
	}
	if _, err := w.Write(body); err != nil || w.Close() != nil {
		return nil, false
	}
	return buf.Bytes(), true
}
