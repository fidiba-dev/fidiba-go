package fidiba

import (
	"cmp"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// Secrets named in free text (algorithms.md 8.2 "Named secrets in text"): password=hunter2 in a log line or an error, a
// fragment of JSON, a header quoted in a message, --password hunter2 in a command. Only the value goes.

// pair is a value to replace, as byte offsets, and the name it was given.
type pair struct {
	from, to int
	name     string
}

// urlEnd is what ends the part of a URL that holds a user name, a password and a host.
const urlEnd = " \t\n\r\f\"'<>`/?#"

var (
	// noSecret and authScheme read text in ASCII lower case: (?i) would also take U+017F for an s.
	//
	// noSecret is a value that says there is no secret, a placeholder, or a marker a first pass left.
	marked     = regexp.MustCompile(`^\[secret:[^\]\[]*\]`)
	noSecret   = regexp.MustCompile(`^(?:null|none|nil|undefined|true|false|\?|\$[0-9]+|%s|\[(?:secret|pii|redacted):[^\]\[]*\])$`)
	port       = regexp.MustCompile(`^[0-9]{1,5}(?:[` + urlEnd + `,;)]|$)`)
	authScheme = regexp.MustCompile(`^(?:basic|bearer|digest|token|negotiate|apikey)[ \t]+`)
	// parserWord is what makes a word such as "token" after it a word of a parser: "Unexpected token: '}'".
	parserWord = regexp.MustCompile(`(?:unexpected|invalid|illegal|unknown|expected|unrecogni[sz]ed|next|last|stray|missing)[ \t]+$`)
	// notSpaced is what follows a word that is no secret of its name: a date, a type and its length ("password
	// varchar(255)"), or another name ("wrong password user=ada42").
	notSpaced = regexp.MustCompile(`^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|[A-Za-z]+\([0-9]|[A-Za-z_][A-Za-z0-9_.-]*=[^=])`)
	// graphQL is a GraphQL document. What follows a name in it can be a variable (password: $password) or, where that is
	// declared, its type.
	graphQL = regexp.MustCompile(strings.ReplaceAll(
		`^~*(?:(?:query|mutation|subscription)(?:~+[A-Za-z_][A-Za-z0-9_]*)?~*[({@]|fragment~+[A-Za-z_][A-Za-z0-9_]*~+on~)`, "~", `[ \t\n\r]`))
	graphQLVariable = regexp.MustCompile(`^\$[A-Za-z_]`)
	graphQLType     = regexp.MustCompile(`^\[*[A-Z][A-Za-z0-9_]*[!\]]*(?:[),= \t\n\r]|$)`)
	// namePath is a path of names and ids, as Redis keys are, and no value: otp:attempts:42. Only one of up to namePathMax
	// characters counts: it is read again from each name in it.
	namePath = regexp.MustCompile(`^[A-Za-z_-]+(?::(?:[A-Za-z_-]+|[0-9]+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}))+$`)
)

const namePathMax = 128

// spacedNames are the plainest names, which count with only spaces after them: "otp 482913", PASSWORD 'hunter2'. Not a
// tab: it ends a cell.
var spacedNames = strings.Fields("password passwd passphrase passcode pwd otp totp cvv cvc pin token secret session apikey")

// prose is what a sentence says after "password:": no value follows. Words of what is wrong with one, of its type, and
// small words.
var prose = toSet(`
	a an the this that these those it its your you we i is are was were be been being am in on of for to from with without within and or if
	as at by via using than then so but not no none yes ok okay can cannot can't could couldn't may might must mustn't shall should
	shouldn't will won't would do don't does doesn't did didn't has hasn't have haven't had need needs needed too very only also all any
	each every some more less most least new old current previous other another same different similar minimum min maximum max length
	long longer short shorter weak strong medium common simple characters character chars digits digit letters letter numbers symbols
	please ensure size enter enters entered choose chosen provide provided type retype repeat confirm confirmed confirmation change changed changes
	reset set unset update updated create created save saved store stored delete deleted remove removed send sent resend forgot forgotten
	lost required optional missing empty blank null nil undefined void unknown valid invalid incorrect correct wrong bad mismatch mismatched
	match matches matched expected unexpected unsupported supported accepted rejected refused denied failed failure fails success successful
	succeeded expired expires expiring active inactive enabled disabled locked unlocked open closed pending ready done complete completed
	available unavailable allowed forbidden unauthorized unauthorised authorized authorised authentication authenticated authorization verification verified verify
	verifying checked check checking validated validation validator cast error errors warning hidden masked redacted filtered encrypted encoded
	hashed hash plain plaintext string str text varchar char boolean bool integer int number numeric float bytes byte object array list
	password passwords passwd passcode passphrase pin otp token secret user username login email account field value values input see try
	use used uses unused when where while who why what which how after before during until because must've here there now
	parameter argument option variable path unbound line command permission syntax substitution directory md5 sha1 sha256 sha512 base64 oauth2`)

// mayHoldPairs reports whether s can hold a named secret at all.
func mayHoldPairs(s string) bool {
	if strings.ContainsAny(s, "=:\\") || strings.Contains(s, "%3D") || strings.Contains(s, "%3d") {
		return true
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '-':
			if !isASCIILetter(byteAt(s, i+1)) {
				continue
			}
			to := i + 2
			for to < i+65 && (isWordByte(byteAt(s, to)) || byteAt(s, to) == '.' || byteAt(s, to) == '-') { // 64 characters at most
				to++
			}
			if byteAt(s, to) == ' ' || isQuote(byteAt(s, to)) {
				return true
			}
		case ' ':
			before := asciiLower(s[max(0, i-10):i])
			if slices.ContainsFunc(spacedNames, func(name string) bool { return strings.HasSuffix(before, name) }) {
				return true
			}
		}
	}
	return false
}

func isPairChar(c byte) bool {
	return 'a' <= c|0x20 && c|0x20 <= 'z' || '0' <= c && c <= '9' || strings.IndexByte("_.-[]%", c) >= 0
}

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

func isBracketEscape(s string) bool {
	return len(s) > 2 && s[1] == '5' && strings.IndexByte("BbDd", s[2]) >= 0
}

// isQuote: MySQL puts names in backticks, and Node prints a string that has both other quotes in it so.
func isQuote(c byte) bool { return c == '"' || c == '\'' || c == '`' }

// pairNameStart is where the letters of a pair's name that end before b start: also those of languages that put spaces between
// words, as in contraseña and пароль. until stops it early.
func pairNameStart(s string, b int, until func(b int) bool) int {
	for b > 0 && !until(b) {
		size := 1
		if c := s[b-1]; c >= utf8.RuneSelf {
			var letter rune
			letter, size = utf8.DecodeLastRuneInString(s[:b])
			if !(letter >= 0xc0 && letter <= 0x24f && letter != 0xd7 && letter != 0xf7 || letter >= 0x300 && letter <= 0x52f || letter >= 0x1e00 && letter <= 0x1eff) {
				break
			}
		} else if !isPairChar(c) {
			break
		}
		b -= size
	}
	return b
}

// pairRun is how many bytes of s from i can be part of a name.
func pairRun(s string, i int) int {
	n := 0
	for i+n < len(s) && isPairChar(s[i+n]) {
		n++
	}
	return n
}

var bracketEscapes = strings.NewReplacer("%5B", "[", "%5b", "[", "%5D", "]", "%5d", "]")

// pairName is the name of a pair: %5B and %5D read as brackets; any other escape before the name, a "[" left open, or a
// "]" that closes none (it ends a marker) separates it.
func pairName(raw string) string {
	n := bracketEscapes.Replace(raw)
	if esc := strings.LastIndexByte(n, '%'); esc >= 0 {
		n = n[esc+1:]
		for range 2 { // two characters, not bytes: "%é…" is no escape, and every SDK reads it alike
			_, size := utf8.DecodeRuneInString(n)
			n = n[size:]
		}
	}
	if strings.Contains(n, "]") {
		from, depth := 0, 0
		for i := 0; i < len(n); i++ {
			switch n[i] {
			case '[':
				depth++
			case ']':
				if depth--; depth < 0 {
					from, depth = i+1, 0
				}
			}
		}
		n = n[from:]
	}
	if open := strings.LastIndexByte(n, '['); open > strings.LastIndexByte(n, ']') {
		return n[open+1:] // "map[Authorization:", "[session="
	}
	return n
}

// quoteRun is how many of the quote at i stand there, limit at most.
func quoteRun(s string, i, limit int) int {
	n := 1
	for n < limit && i+n < len(s) && s[i+n] == s[i] {
		n++
	}
	return n
}

// afterQuote is the character after the quote at i, or after two of them; 0 at the end.
func afterQuote(s string, i int) byte {
	if i += quoteRun(s, i, 2); i < len(s) {
		return s[i]
	}
	return 0
}

// doubled reports whether a string inside a string starts at i, with its quotes written twice:
// "set password = ""hunter2""". Not an empty one.
func doubled(s string, i int) bool {
	return s[i] != '`' && quoteRun(s, i, 3) == 2 && (inWord(s, i) || strings.IndexByte("!#$%*@_", afterQuote(s, i)) >= 0)
}

// inWord reports whether more of a word follows the quote at i, or two in a string inside a string, which is then part
// of a value or of an authority ("it's-S3cret").
func inWord(s string, i int) bool {
	c := afterQuote(s, i)
	return c >= 0x80 || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// quoted is a value in quotes, after the separator and its blanks.
var quoted = regexp.MustCompile("^(?:[befnruBEFNRU]{1,2})?\\\\?[\"'`]")

// closesText reports whether the quote after a "name:" ends the text the name stands in: { prefix: 'session:', password: 'x' }.
func closesText(s string, i int) bool {
	return i < len(s) && isQuote(s[i]) && (i+1 == len(s) || strings.IndexByte(" \t\n\r\f,;:.!?)]}", s[i+1]) >= 0)
}

// hasCharacter reports whether v has a letter or a digit of any alphabet: "****" has none.
func hasCharacter(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; c >= 0x80 || isDigit(c) || isUpper(c) || isLower(c) {
			return true
		}
	}
	return false
}

func hasDigit(v string) bool { return strings.ContainsAny(v, "0123456789") }

func isProse(word string) bool {
	return prose[strings.Replace(asciiLower(word), "\u2019", "'", 1)]
}

// personalIn is the personal data of a text, for the values in it: looked for once, and only when one of them may
// hold some, since most texts have none. A pseudonym can look like a secret where what it stands for did not.
type personalIn struct {
	s      string
	looked bool
	found  []personal
}

// from is the personal data that ends after i.
func (p *personalIn) from(i int) []personal {
	if !p.looked {
		p.looked, p.found = true, findPersonal(p.s, true)
	}
	return p.found[sort.Search(len(p.found), func(k int) bool { return p.found[k].to > i }):]
}

// inNumber reports whether c can stand beside a space in a phone, card or account number.
func inNumber(c byte) bool {
	return '0' <= c && c <= '9' || 'A' <= c && c <= 'Z' || c == '(' || c == ')' || c == '.' || c == '-'
}

// twoGroups is a code written as two groups of three digits: "otp: 482 913".
var twoGroups = regexp.MustCompile(`^[0-9]{3} [0-9]{3}(?:$|[^0-9A-Za-z_.,: ]|[.,: ](?:$|[^0-9]))`)

// end is the end of the value s[a:end], or of the code or the personal data that it ends in: the rest of
// "password=4111 1111 1111 1111" would stay.
func (p *personalIn) end(name string, a, end int) int {
	if end-a == 3 && twoGroups.MatchString(p.s[a:min(len(p.s), a+12)]) {
		if f := fieldOf(name); f.secret != "" && !cardCodes[f.secret] && (!f.weak || f.secret == "pin") {
			return a + 7
		}
	}
	inside := byteAt(p.s, end) == '%' || byteAt(p.s, end) == ' ' && inNumber(byteAt(p.s, end-1)) && inNumber(byteAt(p.s, end+1))
	if !inside { // no space in a number, nor "%26" in an address
		return end
	}
	if found := p.from(end); len(found) > 0 && found[0].from < end {
		return found[0].to
	}
	return end
}

// outside is s[a:b] without its personal data.
func (p *personalIn) outside(a, b int) string {
	if !strings.ContainsAny(p.s[a:b], "0123456789@:") {
		return p.s[a:b]
	}
	var out strings.Builder
	for _, f := range p.from(a) {
		if f.from >= b {
			break
		}
		out.WriteString(p.s[a:max(a, f.from)])
		a = min(b, f.to)
	}
	return out.String() + p.s[a:b]
}

// trimEnd is a word without the marks that can end a sentence.
func trimEnd(word string) string {
	for n := 0; n < 3 && word != "" && strings.IndexByte(".!?)]", word[len(word)-1]) >= 0; n++ {
		word = word[:len(word)-1]
	}
	return word
}

// looksRandom reports whether v, a value without its personal data, has at least four characters and a digit.
func looksRandom(v string) bool { return utf8.RuneCountInString(trimEnd(v)) >= 4 && hasDigit(v) }

// afterScheme is a credential without the "Basic " in front of it.
func afterScheme(word string) string { return word[len(authScheme.FindString(asciiLower(word))):] }

// isValue reports whether a value that no quotes mark, after a name and a colon, is one and not the rest of a sentence.
// outside is the value without its personal data.
func isValue(word string, weak bool, outside func() string) bool {
	word = trimEnd(word)
	credential := afterScheme(word)
	if !hasCharacter(credential) || isProse(credential) { // ****, required
		return false
	}
	if !weak {
		return true
	}
	if strings.HasSuffix(word, ":") { // what is wrong comes after it: "auth: src/index.ts(12,5): error"
		return false
	}
	if credential != word {
		return utf8.RuneCountInString(afterScheme(trimEnd(outside()))) >= 8
	}
	return looksRandom(outside())
}

// option is the name of a command's option that starts at i, and where its value does: --password hunter2, and
// '--password', 'hunter2' in a list of arguments. end is 0 when there is none.
func option(s string, i int) (name string, end int) {
	from := i + 1
	if byteAt(s, from) == '-' {
		from++
	}
	if !isASCIILetter(byteAt(s, from)) {
		return "", 0
	}
	to := from
	for to < len(s) && to-from < 65 && (isWordByte(s[to]) || s[to] == '.' || s[to] == '-') {
		to++
	}
	if to-from > 64 {
		return "", 0
	}
	name = s[from:to]
	if byteAt(s, to) == ' ' {
		return name, skipAny(s, to, " ")
	}
	if isQuote(byteAt(s, to)) && byteAt(s, to+1) == ',' {
		if end = skipAny(s, to+2, " \t"); isQuote(byteAt(s, end)) {
			return name, end
		}
	}
	return "", 0
}

// spacedPairs is the secrets that a space parts from their name.
func spacedPairs(s string, personal *personalIn) []pair {
	var out []pair
	add := func(v int, name string, option bool) {
		quoted := v < len(s) && isQuote(s[v])
		end := v
		if quoted {
			v++
			for end = v; end < len(s) && s[end] != s[v-1]; end++ {
				if s[end] == '\\' {
					end++
				}
			}
			end = min(end, len(s))
		} else {
			if end += indexAnyOr(s[v:], " \t\n\r\f\"'`<>,;"); end > v {
				end = personal.end(name, v, end)
			}
		}
		value := s[v:end]
		// The rest of a word behind a marker is what a first pass left: "PIN [secret:pin]&#160;to".
		if !hasCharacter(value) || marked.MatchString(value) || noSecret.MatchString(asciiLower(value)) {
			return
		}
		f := fieldOf(name)
		digits := digitRun(value, 0, len(value))
		if strings.Trim(value[digits:], ".!?)]") != "" {
			digits = 0 // not only digits
		}
		var is bool
		switch {
		case quoted && (option || !f.weak):
			is = true
		case option:
			is = strings.IndexByte("-|&>", value[0]) < 0 && !isProse(value)
		case f.weak:
			random := value
			if !quoted {
				random = personal.outside(v, end)
			}
			is = unguessable(random) || f.secret == "pin" && digits >= 4 && digits <= 8
		default:
			is = looksRandom(personal.outside(v, end)) && !notSpaced.MatchString(value) && !isProse(trimEnd(value)) || digits == 3 && strings.HasPrefix(f.secret, "cv")
		}
		if is {
			out = append(out, pair{v, end, name})
		}
	}
	for i := 0; i < len(s); {
		n := strings.IndexByte(s[i:], '-')
		if n < 0 {
			break
		}
		dash := i + n
		name, end := option(s, dash)
		if end == 0 {
			i = dash + 1
			continue
		}
		if (dash == 0 || strings.IndexByte(" \t\n\r\f\"'`([,=", s[dash-1]) >= 0) && isSecretName(name) {
			add(end, name, true)
		}
		i = end
	}
	for i := 1; i < len(s); i++ {
		if s[i] != ' ' || isBlank(s[i-1]) {
			continue
		}
		from := i
		for from > 0 && i-from < 11 && isWordByte(s[from-1]) {
			from--
		}
		if i-from < 3 || i-from > 10 || strings.IndexByte("potcsa", s[from]|0x20) < 0 {
			continue
		}
		if name := s[from:i]; slices.Contains(spacedNames, asciiLower(name)) {
			add(skipAny(s, i, " "), name, false)
		}
	}
	return out
}

// inObject reports whether the name that starts at b, with no quotes, names the quoted value at v: { password: 'x' }.
// After a space only when the quote follows directly, as Go prints a protobuf message: user:"app" password:"hunter2".
func inObject(s string, b, v int) bool {
	if b > 0 && isBlank(s[b-1]) && v < len(s) && (isQuote(s[v]) || s[v] == '\\' && v+1 < len(s) && isQuote(s[v+1])) {
		return true
	}
	for b > 0 && isBlank(s[b-1]) {
		b--
	}
	for v < len(s) && isBlank(s[v]) {
		v++
	}
	return (b == 0 || strings.IndexByte("\n\r{(,", s[b-1]) >= 0) && quoted.MatchString(s[v:min(len(s), v+4)])
}

// literal is what a literal of Python or SQL can have before its quote: b'...', E'...'.
var literal = regexp.MustCompile("^[befnruBEFNRU]{1,2}\\\\?[\"'`]")

// endsValue reports whether the byte at i ends an unquoted value. "&", ";" and "," do so only before the next name=, a
// space, or the end, except after a quoted name (JSON). sentence: the name has no quotes, and a ":" after it.
func endsValue(s string, i int, sep byte, sentence bool) bool {
	switch s[i] {
	case ' ', '\t', '\n', '\r', '\f', '<', '>', '`':
		return true
	case '"', '\'':
		return !inWord(s, i)
	case '}', ']':
		return sep == ':' && (!sentence || !isASCIILetter(byteAt(s, i+1)) && !isDigit(byteAt(s, i+1)))
	case '%':
		return sep == '%' && strings.HasPrefix(s[i:], "%26")
	case '&', ';', ',':
		if sep == ':' && !sentence || i+1 == len(s) || strings.IndexByte(" \t\n\r\f", s[i+1]) >= 0 {
			return true
		}
		next := len(s) - len(strings.TrimPrefix(s[i+1:], "amp;"))
		n := pairRun(s, next)
		return n > 0 && byteAt(s, next+n) == '='
	}
	return false
}

// urlUser is what stands before the ":" of an authority: a marker's own ":" does not count.
var urlUser = regexp.MustCompile(`^(?:[^:\[]+|\[(?i:(?:secret|pii|redacted):[^\]\[]*\])?)*`)

// urlPassword is where the password is of the URL whose user name starts at i: from its first ":" to its last "@".
func urlPassword(s string, i int) (from, to int) {
	end := i
	for end < len(s) && (strings.IndexByte(urlEnd, s[end]) < 0 || s[end] != '`' && isQuote(s[end]) && (inWord(s, end) || afterQuote(s, end) == '@')) {
		end++
	}
	at := strings.LastIndexByte(s[i:end], '@')
	if at < 0 {
		return 0, 0
	}
	user := urlUser.FindString(s[i:end])
	if strings.HasPrefix(user, "[") && !strings.Contains(user, "]") { // an IPv6 address
		return 0, 0
	}
	return i + len(user) + 1, i + at
}

// findPairs is every named secret of s, left to right. The separators are "=", "=>", "%3D", a space after a command's
// option or the plainest names, and ":" after a quoted name, after a header name that always holds a secret, before a
// quoted value where an object is printed without quoted names, or before what is a value and no sentence ("password:
// hunter2", not "password: must be longer").
// With onlyURLs, only the passwords of URLs.
func (r *Redactor) findPairs(s string, onlyURLs bool) []pair {
	personal := &personalIn{s: s}
	out := r.separatedPairs(s, onlyURLs, personal)
	if onlyURLs {
		return out
	}
	spaced := spacedPairs(s, personal)
	if len(spaced) == 0 {
		return out
	}
	out = append(out, spaced...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].from < out[j].from })
	n := 0
	for _, p := range out[1:] {
		if p.from <= out[n].to {
			out[n].to = max(out[n].to, p.to)
		} else {
			n++
			out[n] = p
		}
	}
	return out[:n+1]
}

func (r *Redactor) separatedPairs(s string, onlyURLs bool, personal *personalIn) []pair {
	var out []pair
	document := graphQL.MatchString(s)
	from, to := 0, 0 // the password of the URL that i is in, until its ":"
	inside := -1     // where the last such password ends
	urlTo := -1      // where the last URL with a scheme does
	add := func(from, to int, name string) {
		if n := len(out); n > 0 && from <= out[n-1].to {
			out[n-1].to = max(out[n-1].to, to)
		} else {
			out = append(out, pair{from, to, name})
		}
	}
	for i := 0; i < len(s); i++ {
		sep, v := s[i], i+1
		if from < to && i == from-1 {
			if noSecret.MatchString(asciiLower(s[from:to])) {
				i = to - 1
			} else {
				add(from, to, "password")
				inside = to // read on: "//db:1433;password=P@ss" has more of it after the "@"
			}
			from, to = 0, 0
			continue
		}
		switch sep {
		case '%':
			if !strings.HasPrefix(s[v:], "3D") && !strings.HasPrefix(s[v:], "3d") {
				continue
			}
			v = i + 3
		case '=':
			if v < len(s) && s[v] == '=' { // a comparison, or base64 padding
				continue
			}
			if v < len(s) && s[v] == '>' {
				v++
			}
		case ':':
			if byteAt(s, v) == ':' || byteAt(s, i-1) == ':' { // JWT::DecodeError is one name
				continue
			}
		case '/':
			if v == len(s) || s[v] != '/' {
				continue
			}
			// There can be named secrets before the ":" ("//db;password=x;partner=b:1433;user=sa@db").
			from, to = urlPassword(s, v+1)
			if i > urlTo && byteAt(s, i-1) == ':' {
				urlTo = i + indexAnyOr(s[i:], " \t\n\r\f\"'<>`\\")
			}
			continue
		default:
			continue
		}
		if i < inside && sep == ':' || i >= inside && onlyURLs {
			continue
		}
		e := i
		for e > 0 && isBlank(s[e-1]) {
			e--
		}
		var quote, opened byte
		if e > 0 && isQuote(s[e-1]) {
			e--
			quote = s[e]
		}
		// Between "%3D"s the name is what follows the last other escape: going further back would read a run of them each time.
		b := pairNameStart(s, e, func(b int) bool { return sep == '%' && b < e && s[b] == '%' && !isBracketEscape(s[b:]) })
		if b == e {
			continue
		}
		name := pairName(s[b:e])
		if b > 0 && isQuote(s[b-1]) {
			opened = s[b-1]
		}
		header := sep == ':' && (quote == 0 || quote != opened || quote == '`') // `token`: is prose
		if header && b >= 2 && s[b-2:b] == "//" {
			if port.MatchString(s[v:min(len(s), v+6)]) {
				continue // after a host
			}
		}
		sentence := false // "password: ...", where what follows may be prose
		if header && quote == 0 && !r.isSecretHeader(name) {
			header, sentence = false, !inObject(s, b, v)
			if sentence && closesText(s, v) {
				continue
			}
		}
		parameter := sep == '=' && i < urlTo && (byteAt(s, b-1) == '?' || byteAt(s, b-1) == '&' || strings.HasSuffix(s[:b], "&amp;")) &&
			secretQueryNames[normName(name)]
		if name == "" || header && (quote != 0 || !r.isSecretHeader(name)) || !header && !parameter && !isSecretName(name) {
			continue
		}
		weak := fieldOf(name).weak
		if sentence && weak && (!isBlank(byteAt(s, v)) && !isQuote(byteAt(s, v)) || parserWord.MatchString(asciiLower(s[max(0, b-24):b]))) {
			continue
		}
		start := v
		for v < len(s) && isBlank(s[v]) {
			v++
		}
		if v >= len(s) {
			break
		}
		if document && sentence {
			known := graphQLVariable
			if byteAt(s, b-1) == '$' {
				known = graphQLType
			}
			if known.MatchString(s[v:]) {
				continue
			}
		}
		if sep == '=' && v > start {
			// "password= user=bob": the first has no value. Not base64 with its padding ("YWJj=").
			if n := pairRun(s, v); n > 0 && v+n+1 < len(s) && s[v+n] == '=' && strings.IndexByte("= \t\n\r\f", s[v+n+1]) < 0 {
				continue
			}
		}
		if !header {
			if m := literal.FindString(s[v:min(len(s), v+4)]); m != "" {
				v += strings.IndexAny(m, "\\\"'`")
			}
		}
		end := v
		quoted := !header && (isQuote(s[v]) || s[v] == '\\' && v+1 < len(s) && isQuote(s[v+1]))
		switch {
		case header:
			// The rest of the line, or of the quoted text the header stands in.
			for end < len(s) && s[end] != '\n' && s[end] != '\r' && (opened == 0 || s[end] != opened) {
				end++
			}
		case strings.HasPrefix(s[v:], `"""`):
			// A block of GraphQL or Python: all of it is the value, with the quotes and the lines in it.
			v += 3
			for end = v; end < len(s) && !strings.HasPrefix(s[end:], `"""`); end++ {
				if s[end] == '\\' {
					end++
				}
			}
			end = min(end, len(s))
		case isQuote(s[v]):
			q, n := s[v], 1 // n is how often each of its quotes is written
			if doubled(s, v) {
				n = 2
			}
			v += n
			for end = v; end < len(s); end++ {
				if s[end] == q {
					// SQL writes a quote in a string twice: 'it''s'. A "" is one only when more of a word follows: "it""s".
					if quoteRun(s, end, 2*n) < 2*n || n == 1 && (q == '`' || q == '"' && !inWord(s, end)) {
						break
					}
					end += 2*n - 1
				} else if s[end] == '\\' {
					end++
				}
			}
			end = min(end, len(s))
		case s[v] == '\\' && v+1 < len(s) && isQuote(s[v+1]):
			// An escaped quote, in text that is also read decoded: up to the next one, so both readings agree.
			q := s[v+1]
			v += 2
			if n := strings.IndexByte(s[v:], q); n < 0 {
				end = len(s)
			} else if end = v + n; n > 0 && s[end-1] == '\\' {
				end--
			}
		case sep == ':' && (s[v] == '{' || s[v] == '['): // its own fields are judged by name
			continue
		default:
			// "Basic dXNlcjpw": the credential is the next word
			if end = v + len(authScheme.FindString(asciiLower(s[v:min(len(s), v+16)]))); end > v {
				for end < len(s) && isBlank(s[end]) {
					end++
				}
			}
			for ; end < len(s); end++ {
				if from <= end && end < to {
					end = to // it runs into the URL's password
				}
				if endsValue(s, end, sep, sentence) {
					break
				}
			}
			if end > v {
				end = personal.end(name, v, end)
			}
		}
		if end <= v || noSecret.MatchString(asciiLower(s[v:end])) || sentence && v == start && end-v <= namePathMax && namePath.MatchString(s[v:end]) ||
			sentence && !(quoted && hasCharacter(s[v:end]) || !quoted && isValue(s[v:end], weak, func() string { return personal.outside(v, end) })) {
			i = max(i, v-1)
			continue
		}
		if parameter {
			name = normName(name)
		}
		add(v, end, name)
		if i < inside {
			inside = max(inside, end)
		}
		// The quote can have closed a string that ends like a name ('/cb?token=', password: 'x'): there is more to find. So
		// can the last one in a value without quotes (token=abc""Authorization: x).
		if i = end - 1; quoted {
			i = v - 1
		} else if n := strings.LastIndexAny(s[v:end], `"'`); n >= 0 && !header {
			i = v + n
		}
	}
	return out
}

// textMarker is the marker of a named secret in text (8.2): only the word that made the name a secret, since what stands
// before it can be the end of an address or a number ("bob@x.iopassword="). A customer's header and a URL's parameter are
// named in full.
func textMarker(name string) string {
	low := asciiLower(name)
	return "[secret:" + cmp.Or(fieldOf(name).secret, fieldOf(low).secret, low) + "]"
}

// scanPairs replaces the named secrets of a text (8.2), found as written and with JSON escapes decoded, as scanSecrets
// does.
func (r *Redactor) scanPairs(s string) string { return r.scanPairsAgain(s, 4) }

func (r *Redactor) scanPairsAgain(s string, passes int) string {
	if !strings.ContainsAny(s, "=:\\% \t-") {
		return s
	}
	var found []pair
	if d := unescapeIfNeeded(s); d != nil {
		// First, so that a value both readings find is named as the decoded one reads ("\npassword=" as written is
		// npassword).
		for _, p := range r.findPairs(d.text, false) {
			found = append(found, pair{d.rawAt(p.from), d.rawAt(p.to), p.name})
		}
	}
	found = append(found, r.findPairs(s, false)...)
	if len(found) == 0 {
		return s
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].from < found[j].from })
	var merged []replacement
	shortened := false
	for _, p := range found {
		n := len(merged)
		if passes > 1 && n > 0 && p.from == merged[n-1].from && p.to < len(s) && s[p.to] == '"' && s[p.from-1] == '"' {
			// In JSON as written it ends at its own quote. The decoded reading of "pa\\" takes that quote for an escaped
			// one. Only for JSON's quote: in "password = 'it\\'s'" the decoded reading is right.
			shortened = shortened || p.to < merged[n-1].to // the decoded reading has not looked for more in what is left out now
			merged[n-1].to = p.to
		} else if n > 0 && p.from < merged[n-1].to {
			merged[n-1].to = max(merged[n-1].to, p.to)
		} else {
			merged = append(merged, replacement{p.from, p.to, textMarker(p.name)})
		}
	}
	out := splice(s, merged)
	if shortened {
		return r.scanPairsAgain(out, passes-1)
	}
	return out
}

var emailPseudonymCore = regexp.MustCompile(`[a-z2-7]{8}@example\.net`)

// aroundPseudonyms is the parts of a customer-pattern match outside email pseudonyms (8.6a). Rewriting part of a
// pseudonym would leave an address on a domain that is no pseudonym's, which ingest refuses.
func aroundPseudonyms(s string, m [2]int) [][2]int {
	if !strings.Contains(s, "@example.net") {
		return [][2]int{m}
	}
	var out [][2]int
	from := m[0]
	for _, p := range emailPseudonymCore.FindAllStringIndex(s, -1) {
		if p[1] <= from {
			continue
		}
		if p[0] >= m[1] {
			break
		}
		if p[0] > from {
			out = append(out, [2]int{from, p[0]})
		}
		from = p[1]
	}
	if from < m[1] {
		out = append(out, [2]int{from, m[1]})
	}
	return out
}
