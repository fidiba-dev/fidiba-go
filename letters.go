package fidiba

import (
	"strings"
	"unicode/utf8"
)

// Letters of other languages, for names of fields and of people (algorithms.md 8.1, 8.2).

// latin and latinMore are what U+00C0 to U+017F and U+1E00 to U+1EFF are without their accents: "." for none.
const (
	latin     = "AAAAAAACEEEEIIIIDNOOOOO.OUUUUYTsaaaaaaaceeeeiiiidnooooo.ouuuuytyAaAaAaCcCcCcCcDdDdEeEeEeEeEeGgGgGgGgHhHhIiIiIiIiIiIiJjKkkLlLlLlLlLlNnNnNnnNnOoOoOoOoRrRrRrSsSsSsSsTtTtTtUuUuUuUuUuUuWwYyYZzZzZzs"
	latinMore = "AaBbBbBbCcDdDdDdDdDdEeEeEeEeEeFfGgHhHhHhHhHhIiIiKkKkKkLlLlLlLlMmMmMmNnNnNnNnOoOoOoOoPpPpRrRrRrRrSsSsSsSsSsTtTtTtTtUuUuUuUuUuVvVv" +
		"WwWwWwWwWwXxXxYyZzZzZzhtwy....S.AaAaAaAaAaAaAaAaAaAaAaAaEeEeEeEeEeEeEeEeIiIiOoOoOoOoOoOoOoOoOoOoOoOoUuUuUuUuUuUuUuYyYyYyYy......"
)

// plainLetter is a letter in plain letters: ñ is n, and Cyrillic capitals are small.
func plainLetter(c rune) rune {
	plain := byte('.')
	switch {
	case c < 0xc0:
		return c
	case c <= 0x17f:
		plain = latin[c-0xc0]
	case c >= 0x1e00 && c <= 0x1eff:
		plain = latinMore[c-0x1e00]
	case c == 0x1a0:
		return 'O'
	case c == 0x1a1:
		return 'o'
	case c == 0x1af:
		return 'U'
	case c == 0x1b0:
		return 'u'
	case c >= 0x400 && c < 0x410:
		return c + 80
	case c >= 0x410 && c < 0x430:
		return c + 32
	}
	if plain == '.' {
		return c
	}
	return rune(plain)
}

// withoutAccents is a name in plain letters. Its accents can be characters of their own, after their letter.
func withoutAccents(name string) string {
	if isASCII(name) {
		return name
	}
	return strings.Map(func(c rune) rune {
		if c >= 0x300 && c <= 0x36f {
			return -1
		}
		return plainLetter(c)
	}, name)
}

// isCapital reports whether a name can start with this character. A pseudonym has the same answer (8.5): a capital stays
// one, and a letter of a language keeps to it.
func isCapital(c rune) bool {
	plain := plainLetter(c)
	return plain >= 'A' && plain <= 'Z' || c >= 0x370 && !(c >= 0x1e00 && c <= 0x1eff)
}

func isCapitalAt(s string, i int) bool {
	c, size := utf8.DecodeRuneInString(s[i:])
	return size > 0 && isCapital(c)
}

// isNameLetter: the characters of a name's words.
func isNameLetter(c rune) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '\'' || c == '-' || c == '.' || c >= 0xc0
}

// isPersonsName reports whether a text can be a person's name: up to four words with a space between, the first and the
// last with a capital.
func isPersonsName(v string, least int) bool {
	n, last := 1, 0
	for i, c := range v {
		if c == ' ' {
			if n++; n > 4 || i == last {
				return false
			}
			last = i + 1
		} else if !isNameLetter(c) {
			return false
		}
	}
	return n >= least && last < len(v) && isCapitalAt(v, 0) && isCapitalAt(v, last)
}
