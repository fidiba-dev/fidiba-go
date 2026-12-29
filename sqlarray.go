package fidiba

import (
	"errors"
	"strings"
)

var errArray = errors.New("fidiba replay: the recorded value is not an array")

// arrayItem cuts one item from the start of s, the text of a Postgres array after its brace or a comma.
func arrayItem(s string) (text string, quoted bool, rest string, err error) {
	if s == "" {
		return "", false, "", errArray
	}
	if s[0] != '"' {
		i := strings.IndexAny(s, `,{}"\`)
		if i <= 0 || s[i] != ',' && s[i] != '}' {
			return "", false, "", errArray
		}
		return s[:i], false, s[i:], nil
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '"':
			return b.String(), true, s[i+1:], nil
		case '\\':
			if i++; i == len(s) {
				return "", true, "", errArray
			}
		}
		b.WriteByte(s[i])
	}
	return "", true, "", errArray
}

var arrayQuotes = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// mapArray is the text of a Postgres array with each item but NULL changed by f, or false when s is no such array.
func mapArray(s string, f func(string) (string, bool)) (string, bool) {
	if !strings.HasPrefix(s, "{") {
		return "", false
	}
	var out strings.Builder
	depth, opened, item := 0, false, true // item: one comes next
	for {
		switch {
		case s == "":
			return "", false
		case item && s[0] == '{':
			depth++
			opened = true
			out.WriteByte('{')
			s = s[1:]
			continue
		case s[0] == '}' && (opened || !item):
			depth--
			opened, item = false, false
			out.WriteByte('}')
			if s = s[1:]; depth == 0 {
				return out.String(), s == ""
			}
			continue
		case !item && s[0] == ',':
			item = true
			out.WriteByte(',')
			s = s[1:]
			continue
		case !item:
			return "", false
		}
		text, quoted, rest, err := arrayItem(s)
		if err != nil {
			return "", false
		}
		if quoted || !strings.EqualFold(text, "null") {
			var ok bool
			if text, ok = f(text); !ok {
				return "", false
			}
			if quoted || text == "" || strings.EqualFold(text, "null") || strings.ContainsAny(text, "{},\"\\ \t\n\r\v\f") {
				text = `"` + arrayQuotes.Replace(text) + `"`
			}
		}
		out.WriteString(text)
		s, opened, item = rest, false, false
	}
}
