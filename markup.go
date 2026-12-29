package fidiba

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Fields that a text body has in a form of its own (algorithms.md 8.3): the inputs of an HTML page and the columns of a
// CSV file. Both give the values that their field's name rules, each with what replaces it, also when that is the same:
// the text between them is scanned as any other, and a replay must take it apart as the recording did.

// redactValue redacts one named value, which is text and stays text. beside: the other columns of a table.
type redactValue func(name, value string, beside *besides) string

const htmlSpace = " \t\n\r\f"

// htmlAttribute reads the attribute at i, after blanks and slashes: its name, where its value is (from is -1 when it has
// none) and where it ends. ok is false when there is no attribute.
func htmlAttribute(s string, i int) (name string, from, to, end int, ok bool) {
	i = skipAny(s, i, htmlSpace+"/")
	e := i + indexAnyOr(s[i:], htmlSpace+"/>=")
	if e == i {
		return "", 0, 0, 0, false
	}
	name = asciiLower(s[i:e])
	v := skipAny(s, e, htmlSpace)
	if byteAt(s, v) != '=' {
		return name, -1, -1, e, true
	}
	v = skipAny(s, v+1, htmlSpace)
	if q := byteAt(s, v); q == '"' || q == '\'' {
		n := strings.IndexByte(s[v+1:], q)
		if n < 0 {
			return name, -1, -1, e, true
		}
		return name, v + 1, v + 1 + n, v + n + 2, true
	}
	if to = v + indexAnyOr(s[v:], htmlSpace+">"); to == v {
		return name, -1, -1, e, true
	}
	return name, v, to, to, true
}

// skipAny is the first place from i in s that has none of chars.
func skipAny(s string, i int, chars string) int {
	for i < len(s) && strings.IndexByte(chars, s[i]) >= 0 {
		i++
	}
	return i
}

// indexAnyOr is strings.IndexAny, or len(s) when there is none.
func indexAnyOr(s, chars string) int {
	if i := strings.IndexAny(s, chars); i >= 0 {
		return i
	}
	return len(s)
}

// noToken is what a page hides that is long and varied, and no proof of anything: MongoDB's ids, dates, addresses of
// pages. noTokenNames are the last words of the names of such things.
var (
	noToken      = regexp.MustCompile(`^(?:[0-9a-fA-F]{24}$|[0-9]{4}-[0-9]{2}-[0-9]{2}[0-9TZ:., +-]*$|[A-Za-z][A-Za-z0-9+.-]*://)`)
	noTokenNames = toSet("id ids at date url uri path next redirect to version")
)

// isToken reports whether what a page hides is there to prove something, since no one could guess it: a state, a nonce, a
// signed form.
func isToken(name, value string) bool {
	long := func(v string) bool { return utf8.RuneCountInString(v) >= 16 && varied(v) }
	return long(value) && !uuidRe.MatchString(value) && !noToken.MatchString(value) && !noTokenNames[lastWord(name)] && long(withoutPersonal(value))
}

// inputValues is the values of <input> and <meta> elements, each ruled by the element's name (or id): a page repeats
// what was typed, and holds its CSRF token. What is in a password box is a password whatever its name is, and what looks
// like a token in a hidden one is a token. cut: the page goes on, so a tag that is not closed loses all of it, since its
// attributes can't be told apart.
func inputValues(s string, cut bool, redact redactValue) []replacement {
	var out []replacement
	for i := 0; ; {
		n := strings.IndexByte(s[i:], '<')
		if n < 0 {
			return out
		}
		start := i + n
		i = start + 1
		size := 0
		for _, tag := range [...]string{"input", "meta"} {
			if e := i + len(tag); e < len(s) && asciiLower(s[i:e]) == tag && strings.IndexByte(htmlSpace+"/", s[e]) >= 0 {
				size = len(tag)
			}
		}
		if size == 0 {
			continue
		}
		i += size
		attrs := map[string][2]int{}
		for {
			name, from, to, end, ok := htmlAttribute(s, i)
			if !ok {
				break
			}
			i = end
			if _, had := attrs[name]; !had && from >= 0 { // the first of two counts
				attrs[name] = [2]int{from, to}
			}
		}
		if cut && byteAt(s, skipAny(s, i, htmlSpace+"/")) != '>' {
			return append(out, replacement{start, len(s), ""})
		}
		at, ok := attrs["value"]
		if !ok {
			if at, ok = attrs["content"]; !ok {
				continue
			}
		}
		text := func(name string) string { return s[attrs[name][0]:attrs[name][1]] }
		value := s[at[0]:at[1]]
		var name string
		kind := asciiLower(text("type"))
		if kind == "password" {
			name = "password"
		} else {
			for _, k := range [...]string{"name", "id", "property"} {
				if name == "" {
					name = text(k)
				}
			}
		}
		if kind == "hidden" && saysNothing(name) && isToken(name, value) {
			name = "token"
		}
		if rulesValue(name) {
			out = append(out, replacement{at[0], at[1], redact(name, value, nil)})
		}
	}
}

// rulesValue reports whether a name says what its value is.
func rulesValue(name string) bool { return !saysNothing(name) || fieldOf(name).link }

// mayRunOn reports whether a secret in a cell could be read on into the next one, as "Cookie: a=b" is to the end of its
// line. A time holds none.
func mayRunOn(cell string) bool {
	return mayHoldPairs(cell) && strings.Trim(cell, "0123456789TZ:., +/-") != ""
}

// namedCells is the cells of a CSV or TSV text whose column's name, in its first line, is that of a secret or of
// personal data. Others that may hold a named secret are scanned one by one, so that it takes nothing of the next cell
// with it.
func namedCells(s string, tabs bool, redact redactValue, scan func(string) string) []replacement {
	i := 0
	if strings.HasPrefix(s, "\ufeff") {
		i = len("\ufeff")
	}
	i = skipAny(s, i, "\r\n") // the names are on the first line that has any
	delimiter := byte('\t')
	if !tabs {
		delimiter = delimiterOf(s[i:])
	}
	pairs := mayHoldPairs(s) // in any cell
	var beside besides
	var out []replacement
	named, header, column := false, true, 0
	for i < len(s) {
		blanks := " \t"
		if delimiter == '\t' {
			blanks = " "
		}
		quoted := false
		if q := skipAny(s, i, blanks); byteAt(s, q) == '"' { // a, "b"
			i, quoted = q, true
		}
		from, to := i, 0
		if quoted {
			i++
			from = i
			for ; i < len(s); i++ {
				if s[i] == '"' {
					if byteAt(s, i+1) != '"' {
						break
					}
					i++
				}
			}
			i = min(i, len(s))
			to = i
			i = min(i+1, len(s))
		}
		for i < len(s) && s[i] != delimiter && s[i] != '\n' && s[i] != '\r' {
			i++
		}
		if !quoted {
			to = i
		}
		cell := s[from:to]
		if header {
			name := strings.Trim(cell, " \t")
			beside.names = append(beside.names, name)
			named = named || rulesValue(name)
		}
		byName := !header && column < len(beside.names) && rulesValue(beside.names[column])
		if byName || pairs && mayRunOn(cell) {
			if quoted { // {""token"": ""...""} is JSON
				cell = strings.ReplaceAll(cell, `""`, `"`)
			}
			var red string
			if byName {
				red = redact(beside.names[column], cell, &beside)
			} else {
				red = scan(cell)
			}
			if quoted {
				red = strings.ReplaceAll(red, `"`, `""`)
			}
			out = append(out, replacement{from, to, red})
		}
		if byteAt(s, i) == delimiter && i < len(s) {
			column++
		} else {
			if header && !named && !pairs {
				return out
			}
			if byteAt(s, i) == '\r' && byteAt(s, i+1) == '\n' {
				i++
			}
			header, column = false, 0
		}
		i++
	}
	return out
}

// delimiterOf is the delimiter that a header line has most of.
func delimiterOf(s string) byte {
	const delimiters = ",;\t|"
	var counts [len(delimiters)]int
	quoted := false
	for i := 0; i < len(s) && (quoted || s[i] != '\n' && s[i] != '\r'); i++ {
		if s[i] == '"' {
			quoted = !quoted
		} else if d := strings.IndexByte(delimiters, s[i]); d >= 0 && !quoted {
			counts[d]++
		}
	}
	best := 0
	for d, n := range counts {
		if n > counts[best] {
			best = d
		}
	}
	return delimiters[best]
}
