package fidiba

// Customer redaction patterns (algorithms.md 8.6a): a small syntax with possessive quantifiers, matched in linear
// time the same way in every SDK.

import (
	"errors"
	"strings"
)

type patToken struct {
	set      [128]bool
	negated  bool
	dot      bool
	min, max int
}

const (
	patSpecial    = `\[]{}()|*+?.^$`
	maxPatterns   = 50
	maxPatternLen = 200
	maxRepeat     = 64
	minPatMatch   = 6
	maxPatMatch   = 128
)

var errPattern = errors.New("invalid redaction pattern")

func shorthand(set *[128]bool, e byte) bool {
	switch e {
	case 'd':
		for c := '0'; c <= '9'; c++ {
			set[c] = true
		}
	case 'w':
		for c := '0'; c <= '9'; c++ {
			set[c] = true
		}
		for c := 'A'; c <= 'Z'; c++ {
			set[c] = true
		}
		for c := 'a'; c <= 'z'; c++ {
			set[c] = true
		}
		set['_'] = true
	case 's':
		for _, c := range []byte{' ', '\t', '\n', '\r', '\f'} {
			set[c] = true
		}
	default:
		return false
	}
	return true
}

func printable(c byte) bool { return c >= ' ' && c <= '~' }

func compilePattern(p string) ([]patToken, error) {
	if len(p) == 0 || len(p) > maxPatternLen {
		return nil, errPattern
	}
	for i := 0; i < len(p); i++ {
		if p[i] >= 0x80 {
			return nil, errPattern // printable ASCII only
		}
	}
	at := func(i int) int {
		if i < len(p) {
			return int(p[i])
		}
		return -1
	}
	var tokens []patToken
	i := 0
	for i < len(p) {
		t := patToken{min: 1, max: 1}
		c := p[i]
		switch {
		case c == '\\':
			e := at(i + 1)
			if e < 0 {
				return nil, errPattern
			}
			if !shorthand(&t.set, byte(e)) {
				if !strings.ContainsRune(patSpecial+"-", rune(e)) {
					return nil, errPattern
				}
				t.set[e] = true
			}
			i += 2
		case c == '.':
			t.dot = true
			i++
		case c == '[':
			i++
			if at(i) == '^' {
				t.negated = true
				i++
			}
			empty := true
			for {
				ch := at(i)
				if ch < 0 {
					return nil, errPattern
				}
				if ch == ']' {
					i++
					break
				}
				var lo int
				if ch == '\\' {
					e := at(i + 1)
					i += 2
					if e >= 0 && shorthand(&t.set, byte(e)) {
						empty = false
						continue
					}
					if e < 0 || !strings.ContainsRune(`\[]^-`, rune(e)) {
						return nil, errPattern
					}
					lo = e
				} else {
					if !printable(byte(ch)) || strings.ContainsRune("[^-", rune(ch)) {
						return nil, errPattern
					}
					lo = ch
					i++
				}
				hi := lo
				if at(i) == '-' && at(i+1) != ']' && at(i+1) >= 0 {
					ch = at(i + 1)
					if ch == '\\' {
						e := at(i + 2)
						if e < 0 || !strings.ContainsRune(`\[]^-`, rune(e)) {
							return nil, errPattern
						}
						hi = e
						i += 3
					} else {
						if !printable(byte(ch)) || ch == '[' || ch == '^' {
							return nil, errPattern
						}
						hi = ch
						i += 2
					}
					if hi < lo {
						return nil, errPattern
					}
				}
				for x := lo; x <= hi; x++ {
					t.set[x] = true
				}
				empty = false
			}
			if empty {
				return nil, errPattern
			}
		case printable(c) && !strings.ContainsRune(patSpecial, rune(c)):
			t.set[c] = true
			i++
		default:
			return nil, errPattern
		}
		if at(i) == '?' {
			t.min = 0
			i++
		} else if at(i) == '{' {
			j := i + 1
			m, j, ok := readInt(p, j)
			if !ok {
				return nil, errPattern
			}
			n := m
			if at(j) == ',' {
				n, j, ok = readInt(p, j+1)
				if !ok {
					return nil, errPattern
				}
			}
			if at(j) != '}' {
				return nil, errPattern
			}
			if n > maxRepeat || m > n || n == 0 {
				return nil, errPattern
			}
			t.min, t.max = m, n
			i = j + 1
		}
		tokens = append(tokens, t)
	}
	lo, hi := 0, 0
	for _, t := range tokens {
		lo += t.min
		hi += t.max
	}
	if lo < minPatMatch || hi > maxPatMatch {
		return nil, errPattern
	}
	return tokens, nil
}

// readInt reads 1 or 2 decimal digits.
func readInt(p string, i int) (int, int, bool) {
	n, d := 0, 0
	for i < len(p) && p[i] >= '0' && p[i] <= '9' && d < 2 {
		n = n*10 + int(p[i]-'0')
		i++
		d++
	}
	return n, i, d > 0
}

func compilePatterns(list []string) ([][]patToken, bool) {
	if len(list) > maxPatterns {
		return nil, false
	}
	out := make([][]patToken, 0, len(list))
	for _, p := range list {
		t, err := compilePattern(p)
		if err != nil {
			return nil, false
		}
		out = append(out, t)
	}
	return out, true
}

func (t *patToken) accepts(r rune) bool {
	if t.dot {
		return r != '\n'
	}
	in := r < 128 && r >= 0 && t.set[r]
	return in != t.negated
}

func matchAt(tokens []patToken, rs []rune, i int) int {
	for k := range tokens {
		t := &tokens[k]
		n := 0
		for n < t.max && i < len(rs) && t.accepts(rs[i]) {
			i++
			n++
		}
		if n < t.min {
			return -1
		}
	}
	return i
}

// runeText is a string by code point, with the byte offset of each and of the end. Made once for all the patterns.
type runeText struct {
	rs  []rune
	off []int
}

func newRuneText(s string) *runeText {
	t := &runeText{make([]rune, 0, len(s)), make([]int, 0, len(s)+1)}
	for i, c := range s {
		t.rs, t.off = append(t.rs, c), append(t.off, i)
	}
	t.off = append(t.off, len(s))
	return t
}

// findMatches is where one pattern matches, as byte offsets, left to right without overlap.
func findMatches(tokens []patToken, t *runeText) [][2]int {
	rs, off := t.rs, t.off
	var out [][2]int
	for i := 0; i < len(rs); {
		if e := matchAt(tokens, rs, i); e > i {
			out = append(out, [2]int{off[i], off[e]})
			i = e
		} else {
			i++
		}
	}
	return out
}
