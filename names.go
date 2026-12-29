package fidiba

import (
	_ "embed"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

// People's names in free text (algorithms.md 8.2a), off unless Policy.Names is set. A name is a given name from a fixed
// list followed by a family name from another, or a word after a title ("Mrs Okonkwo"). No model: every SDK must find
// the same names, in linear time, inside a request.

//go:embed names.txt
var namesText string

type nameLists struct {
	first, last, ambiguous map[string]bool
	firstPool, lastPool    []string
}

// loadNames reads the lists on first use: most apps never turn names on.
var loadNames = sync.OnceValue(func() *nameLists {
	by := map[string][]string{}
	for _, line := range strings.Split(strings.TrimRight(namesText, "\n"), "\n") {
		k, v, _ := strings.Cut(line, ":")
		by[k] = strings.Split(v, " ")
	}
	set := func(k string) map[string]bool {
		m := make(map[string]bool, len(by[k]))
		for _, w := range by[k] {
			m[w] = true
		}
		return m
	}
	return &nameLists{set("first"), set("last"), set("ambiguous"), by["first_pool"], by["last_pool"]}
})

const nameLetter = `[A-Za-z\x{C0}-\x{D6}\x{D8}-\x{F6}\x{F8}-\x{24F}]`

var (
	nameWord   = regexp.MustCompile(nameLetter + `+(?:['\x{2019}-]` + nameLetter + `+)*`)
	possessive = regexp.MustCompile(`.['\x{2019}][sS]$`)
	nameTitles = map[string]bool{"mr": true, "mrs": true, "ms": true, "miss": true, "mx": true, "dr": true, "prof": true}
)

// maxNameWords is the most words one name can have, titles aside.
const maxNameWords = 6

type nameKind byte

const (
	kindTitle nameKind = iota
	kindInitial
	kindFirst
	kindLast
)

type word struct {
	start, end int
	text       string
	low        string // lower case, for the lists
	kind       nameKind
}

func (w *word) isCap() bool {
	c, _ := utf8.DecodeRuneInString(w.text)
	return 'A' <= c && c <= 'Z' || 0xC0 <= c && c <= 0xDE
}

func (w *word) single() bool { return utf8.RuneCountInString(w.text) == 1 }

func nameLower(w string) string {
	return strings.Map(func(c rune) rune {
		switch {
		case 'A' <= c && c <= 'Z', 0xC0 <= c && c <= 0xDE:
			return c + 32
		case c == 0x2019:
			return '\''
		}
		return c
	}, w)
}

func nameWords(s string) []word {
	outside := func(c byte) bool { return '0' <= c && c <= '9' || c == '_' || c == '@' }
	var out []word
	for _, m := range nameWord.FindAllStringIndex(s, -1) {
		if m[0] > 0 && outside(s[m[0]-1]) || m[1] < len(s) && outside(s[m[1]]) {
			continue
		}
		text := s[m[0]:m[1]]
		if possessive.MatchString(text) { // Alice Johnson's
			text = strings.TrimSuffix(strings.TrimSuffix(text[:len(text)-1], "'"), "\u2019")
		}
		out = append(out, word{start: m[0], end: m[0] + len(text), text: text, low: nameLower(text)})
	}
	return out
}

func (l *nameLists) isFirst(w *word) bool {
	if l.first[w.low] {
		return true
	}
	head, _, hyphen := strings.Cut(w.low, "-")
	return hyphen && l.first[head]
}

func (l *nameLists) isLast(w *word) bool {
	if l.last[w.low] {
		return true
	}
	if strings.IndexByte(w.low, '-') >= 0 {
		for _, p := range strings.Split(w.low, "-") {
			if l.last[p] {
				return true
			}
		}
	}
	return false
}

// joined reports whether one name can go on from word a to word b: one to three spaces (a tab parts columns), after a
// "." when a is a title or initial.
func joined(s string, a, b *word) bool {
	i := a.end
	if s[i] == '.' && (a.single() || nameTitles[a.low]) {
		i++
	}
	n := b.start - i
	return n >= 1 && n <= 3 && strings.Trim(s[i:b.start], " ") == ""
}

// nameAt is the words of the name that starts at word i, with their kinds, or nil.
func (l *nameLists) nameAt(s string, ws []word, i int) []word {
	w := ws[i]
	if !w.isCap() {
		return nil
	}
	var found []word
	add := func(w word, k nameKind) {
		w.kind = k
		found = append(found, w)
	}
	follows := func(j int) bool { return j < len(ws) && joined(s, &ws[j-1], &ws[j]) && ws[j].isCap() }
	limit, kept, family, j := maxNameWords, 0, false, i
	title := nameTitles[w.low]
	if title {
		limit++
		add(w, kindTitle)
		for j++; len(found) < maxNameWords && follows(j) && ws[j].single(); j++ {
			add(ws[j], kindInitial)
		}
		if !follows(j) || ws[j].single() || nameTitles[ws[j].low] {
			return nil
		}
		if family = !l.isFirst(&ws[j]); family {
			add(ws[j], kindLast)
		} else {
			add(ws[j], kindFirst)
		}
		kept = len(found)
	} else {
		if w.single() || !l.isFirst(&w) {
			return nil
		}
		add(w, kindFirst)
	}
loop:
	for j++; len(found) < limit && follows(j); j++ {
		switch t := ws[j]; {
		case t.single():
			add(t, kindInitial)
		case l.isLast(&t) || title && !family && !nameTitles[t.low]:
			add(t, kindLast)
			family = true
			kept = len(found)
		case l.isFirst(&t):
			add(t, kindFirst)
		default:
			break loop
		}
	}
	if kept == 0 {
		return nil
	}
	found = found[:kept]
	if !title {
		// "May Day", "Austin Lane": every word is as often another one.
		person := false
		for _, t := range found {
			person = person || t.kind != kindInitial && !l.ambiguous[t.low]
		}
		if !person {
			return nil
		}
	}
	return found
}

// findNames is where names are in s, left to right.
func findNames(s string) [][]int {
	l := loadNames()
	ws := nameWords(s)
	var out [][]int
	for i := 0; i < len(ws); i++ {
		if name := l.nameAt(s, ws, i); name != nil {
			out = append(out, []int{name[0].start, name[len(name)-1].end})
			i += len(name) - 1
		}
	}
	return out
}

// pseudonymName is another name in place of one findNames found: each word becomes one of the same kind, picked by
// stream (8.5), so the detector finds the pseudonym too, with the same length in words. Titles and the text between
// words stay.
func (r *Redactor) pseudonymName(name string) string {
	l := loadNames()
	ws := nameWords(name)
	if len(ws) == 0 {
		return name
	}
	found := l.nameAt(name, ws, 0)
	if found == nil {
		return name
	}
	var low []string
	for _, w := range found {
		if w.kind != kindTitle {
			low = append(low, w.low)
		}
	}
	b := r.stream("name", strings.Join(low, " "), 2*len(found))
	var out strings.Builder
	last := 0
	for i, w := range found {
		out.WriteString(name[last:w.start])
		last = w.end
		pool := l.lastPool
		switch w.kind {
		case kindTitle:
			out.WriteString(w.text)
			continue
		case kindInitial:
			out.WriteByte('A' + b[2*i]%26)
			continue
		case kindFirst:
			pool = l.firstPool
		}
		p := pool[(int(b[2*i])<<8|int(b[2*i+1]))%len(pool)]
		if strings.ContainsAny(w.text, "abcdefghijklmnopqrstuvwxyz") {
			p = strings.ToUpper(p[:1]) + p[1:]
		} else {
			p = strings.ToUpper(p)
		}
		out.WriteString(p)
	}
	return out.String() + name[last:]
}
