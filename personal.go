package fidiba

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Personal data found by its form (algorithms.md 8.2) and the parts of its pseudonyms that keep that form (8.5): a
// pseudonym is found again as the same kind, so a raw value and its pseudonym give one match key (2.5).
//
// The patterns are written out by hand where a regular expression would read every character several times.

// personal is personal data in a text, as byte offsets, and its kind.
type personal struct {
	from, to int
	kind     string
}

// streamFunc gives n bytes that depend on the key and on v only.
type streamFunc func(v string, n int) []byte

// emailPseudonym is an email pseudonym (8.5): masked whole first, with whatever the email pattern would have taken around it, so two adjacent pseudonyms can't merge into one match.
var emailPseudonym = regexp.MustCompile(`[A-Za-z0-9._%+\x{c0}-\x{d6}\x{d8}-\x{f6}\x{f8}-\x{52f}\x{1e00}-\x{1eff}-]{0,56}[a-z2-7]{8}@example\.net(?:[A-Za-z0-9.\x{c0}-\x{d6}\x{d8}-\x{f6}\x{f8}-\x{52f}\x{1e00}-\x{1eff}-]*\.[A-Za-z]{2,24})?`)

// isAddressLetter: the letters of Latin (Vietnamese too), Greek and Cyrillic, which an address can have in its name and domain:
// josé@example.com.
func isAddressLetter(c rune) bool {
	return c >= 0xc0 && c <= 0x52f && c != 0xd7 && c != 0xf7 || c >= 0x1e00 && c <= 0x1eff
}

// localPhone is a phone number as people write them at home. Only their layout and leading digits count, which the
// pseudonym keeps. It is tried where a number starts.
var localPhone = regexp.MustCompile(`^(?:` + strings.Join([]string{
	`00[1-9]\d{9,12}\b`,                        // 00447700900123
	`00[1-9]\d{0,2}(?:[ -]\d{2,6}){2,4}\b`,     // 0044 7700 900123
	`0[1-9]\d{8,9}\b`,                          // 0772123456
	`0[1-9]\d{0,3}[ -]\d{3,4}[ -]\d{3,4}\b`,    // 020 7946 0958
	`0[1-9]\d{2,3}[ -]\d{6}\b`,                 // 07700 900123
	`(?:1[ .-]?)?\(\d{3}\) ?\d{3}[ .-]\d{4}\b`, // (415) 555-0132
	`(?:1[ .-])?(?:\d{3}-\d{3}-\d{4}|\d{3}\.\d{3}\.\d{4}|\d{3} \d{3} \d{4})\b`, // 415-555-0132
}, "|") + `)`)

// localPhoneMax is more than the longest localPhone and the character after it.
const localPhoneMax = 48

// byteAt is the byte of s at i, or 0 when there is none, which is part of nothing that is looked for.
func byteAt(s string, i int) byte {
	if i < 0 || i >= len(s) {
		return 0
	}
	return s[i]
}

func isWordByte(c byte) bool { return isDigit(c) || isUpper(c) || isLower(c) || c == '_' }

func isHex(c byte) bool { return isDigit(c) || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f' }

func digitsOf(s string) string {
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return strings.Map(func(c rune) rune {
				if c >= '0' && c <= '9' {
					return c
				}
				return -1
			}, s)
		}
	}
	return s
}

// digitRun is how many digits s has from i, limit at most.
func digitRun(s string, i, limit int) int {
	n := 0
	for n < limit && isDigit(byteAt(s, i+n)) {
		n++
	}
	return n
}

func luhnValid(digits string) bool {
	if digits == "" {
		return false
	}
	total := 0
	for i := 0; i < len(digits); i++ {
		d := int(digits[len(digits)-1-i] - '0')
		if i%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		total += d
	}
	return total%10 == 0
}

// findEmails is every match of [A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}, where both parts can also have
// address letters.
func findEmails(s string) [][2]int {
	var out [][2]int
	last := 0 // where the match before ends
	for at := strings.IndexByte(s, '@'); at >= 0; {
		from, end := at, emailEnd(s, at+1, true)
		for n := 0; end > 0 && from > last && n < 64; n++ {
			if c := s[from-1]; c >= utf8.RuneSelf {
				letter, size := utf8.DecodeLastRuneInString(s[:from])
				if !isAddressLetter(letter) {
					break
				}
				from -= size
			} else if isWordByte(c) || strings.IndexByte(".%+-", c) >= 0 {
				from--
			} else {
				break
			}
		}
		if from < at {
			out = append(out, [2]int{from, end})
			last = end
		}
		next := strings.IndexByte(s[max(at+1, last):], '@')
		if next < 0 {
			break
		}
		at = max(at+1, last) + next
	}
	return out
}

// findEncodedEmails is every address as a link in a text has it, "ann%2Bnews%40quill.io": the matches of
//
//	(?<!%)(?<!%[0-9A-Fa-f])[A-Za-z0-9._+-]{1,64}(?:ESCAPE[A-Za-z0-9._+-]{0,64}){0,6}%40[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}
//
// where ESCAPE is a "+" or an address letter (addressEscape). It doesn't start inside an escape: "email%3Dann%40quill.io".
func findEncodedEmails(s string) [][2]int {
	var out [][2]int
	last := 0 // where the match before ends
	for i := 0; ; {
		n := strings.Index(s[i:], "%40")
		if n < 0 {
			return out
		}
		at := i + n
		i = at + 3
		end := emailEnd(s, i, false)
		if end == 0 {
			continue
		}
		from := at
		for to, part := at, 0; part <= 6; part++ {
			start := to
			for start > last && to-start < 64 && addressEscape(s[last:start]) == 0 && (isWordByte(s[start-1]) || strings.IndexByte(".+-", s[start-1]) >= 0) {
				start--
			}
			escape := addressEscape(s[last:start])
			for start < to && (byteAt(s, start-1) == '%' || byteAt(s, start-2) == '%' && isHex(s[start-1])) {
				start++
			}
			if start < to {
				from = start
			}
			if escape == 0 {
				break
			}
			to = start - escape
		}
		if from < at {
			out = append(out, [2]int{from, end})
			last, i = end, end
		}
	}
}

// addressEscape is how long the escape is that s ends in, or 0: of a "+", or of a letter from U+00C0 to U+053F or from
// U+1E00 to U+1EFF.
func addressEscape(s string) int {
	n := len(s)
	if n >= 3 && s[n-3] == '%' && s[n-2] == '2' && s[n-1]|0x20 == 'b' {
		return 3
	}
	if n < 6 || s[n-3] != '%' || s[n-6] != '%' || !isHex(s[n-1]) || !isHex(s[n-4]) || strings.IndexByte("89ABab", s[n-2]) < 0 {
		return 0
	}
	if s[n-5]|0x20 == 'c' && s[n-4] >= '3' || s[n-5]|0x20 == 'd' && s[n-4] <= '4' {
		return 6
	}
	if n >= 9 && strings.EqualFold(s[n-9:n-4], "%E1%B") && strings.IndexByte("89ABab", s[n-4]) >= 0 {
		return 9
	}
	return 0
}

// decodedEmail is an address that a link has, without its escapes. ok is false for any other.
func decodedEmail(v string) (decoded string, ok bool) {
	if strings.Contains(v, "@") || !strings.Contains(v, "%40") {
		return v, false
	}
	v = strings.NewReplacer("%40", "@", "%2B", "+", "%2b", "+").Replace(v)
	return escapedLetter.ReplaceAllStringFunc(v, lenientDecode), true
}

// escapedLetter is the escape of an address letter.
var escapedLetter = regexp.MustCompile(`(?:%[Cc][2-9A-Fa-f]|%[Dd][0-9A-Fa-f]|%[Ee]1%[Bb][89ABab])%[89ABab][0-9A-Fa-f]`)

// emailEnd is where the address whose domain starts at i ends, or 0. letters: the domain can have address letters.
func emailEnd(s string, i int, letters bool) int {
	end := i
	for n := 0; end < len(s) && n < 254; n++ {
		if c := s[end]; letters && c >= utf8.RuneSelf {
			letter, size := utf8.DecodeRuneInString(s[end:])
			if !isAddressLetter(letter) {
				break
			}
			end += size
		} else if isWordByte(c) && c != '_' || c == '.' || c == '-' {
			end++
		} else {
			break
		}
	}
	for dot := end - 1; dot > i; dot-- {
		if s[dot] != '.' {
			continue
		}
		n := 0
		for n < 24 && isASCIILetter(byteAt(s, dot+1+n)) {
			n++
		}
		if n >= 2 {
			return dot + 1 + n
		}
	}
	return 0
}

// otherNumber is where another number starts inside the international number s[a:b], or 0: "+44 7700 900123 123-45-6789".
// No phone number has 16 digits.
func otherNumber(s string, a, b int) int {
	digits, group := 0, 0 // group: the last that can be another number
	for i := a; i < b; i++ {
		if !isDigit(s[i]) {
			continue
		}
		if digits >= 8 && s[i-1] == ' ' {
			if group = i; ssnEnd(s, i) > 0 || ipv4End(s, i) > 0 || cardEnd(s, i) > 0 {
				return i
			}
		}
		if digits++; digits > 15 {
			return group
		}
	}
	return 0
}

// findPhones is the international numbers: \+\d[\d ().-]{6,18}\d. One that stops inside a longer run of digits gives that
// run back, since it is another number: "+256 772 123 456 0772123457". So does one of North America with more than its
// eleven digits, and any with an SSN, an IPv4 address or a card number after it, or with more than 15 digits.
func findPhones(s string) [][2]int {
	var out [][2]int
	for i := 0; ; {
		n := strings.IndexByte(s[i:], '+')
		if n < 0 {
			return out
		}
		a := i + n
		i = a + 1
		if !isDigit(byteAt(s, a+1)) {
			continue
		}
		b := 0
		for j := a + 2; j < len(s) && j < a+21 && (isDigit(s[j]) || strings.IndexByte(" ().-", s[j]) >= 0); j++ {
			if j >= a+8 && isDigit(s[j]) {
				b = j + 1
			}
		}
		if b == 0 {
			continue
		}
		if other := otherNumber(s, a, b); other > 0 {
			for b = other; !isDigit(s[b-1]); {
				b--
			}
			out = append(out, [2]int{a, b})
			i = b
			continue
		}
		digits, cut := 0, a
		for ; digits < 11 && cut < b; cut++ {
			if isDigit(s[cut]) {
				digits++
			}
		}
		if s[a+1] == '1' && cut < b && !isDigit(s[cut]) {
			b = cut
		} else if isDigit(byteAt(s, b)) {
			run := b
			for isDigit(s[run-1]) {
				run--
			}
			for run > a && !isDigit(s[run-1]) {
				run--
			}
			if len(digitsOf(s[a:run])) >= 8 {
				b = run
			}
		}
		out = append(out, [2]int{a, b})
		i = b
	}
}

// findNumbers is every match of a pattern that starts with a digit at the start of a word, or with "(" when brackets.
// match gives where the one that starts at i ends, or 0.
func findNumbers(s string, brackets bool, match func(s string, i int) int) [][2]int {
	var out [][2]int
	for i := 0; i < len(s); i++ {
		if isDigit(s[i]) && !isWordByte(byteAt(s, i-1)) || brackets && s[i] == '(' {
			if end := match(s, i); end > 0 {
				out = append(out, [2]int{i, end})
				i = end - 1
			}
		}
	}
	return out
}

// cardLengths is the lengths, shortest first, of the card numbers that start with these digits: no other 13 to 19 digits
// are a card. The first that fits counts, so that a security code after a card is not read as more of it.
func cardLengths(d string) []int {
	four, _ := strconv.Atoi(d[:min(len(d), 4)])
	two, _ := strconv.Atoi(d[:min(len(d), 2)])
	switch {
	case d[0] == '4':
		return []int{16, 19}
	case two >= 51 && two <= 55, four >= 2221 && four <= 2720:
		return []int{16}
	case two == 34, two == 37:
		return []int{15}
	case four >= 3000 && four <= 3059, four == 3095, two == 36, two == 38, two == 39:
		return []int{14, 16}
	case d[0] == '6', two == 50, two >= 56 && two <= 58, two == 81, four >= 3528 && four <= 3589, four >= 2200 && four <= 2204:
		return []int{16, 17, 18, 19}
	case two == 82, four == 9792, four == 8600, four == 9860:
		return []int{16}
	}
	return nil
}

func isCard(digits string) bool {
	return len(digits) >= 14 && len(digits) <= 19 && slices.Contains(cardLengths(digits), len(digits)) && luhnValid(digits)
}

// cardEnd matches a card number: digits with single spaces or hyphens between them. What follows one (an expiry date, a
// CVV) is not part of it.
func cardEnd(s string, i int) int {
	var first [4]byte
	var lengths []int
	// The Luhn sums of what is read so far, by which digits count twice: those at even places, or at odd ones.
	var sums [2]int
	for j, n := i, 0; n < 19 && j < len(s); {
		if !isDigit(s[j]) {
			if s[j] != ' ' && s[j] != '-' || !isDigit(byteAt(s, j+1)) {
				break
			}
			j++
		}
		digit := int(s[j] - '0')
		sums[n%2] += digit*2 - digit/5*9
		sums[1-n%2] += digit
		if n < len(first) {
			first[n] = s[j]
		}
		j++
		n++
		if n == len(first) {
			if lengths = cardLengths(string(first[:])); lengths == nil {
				return 0
			}
		}
		if n >= 14 && sums[n%2]%10 == 0 && slices.Contains(lengths, n) && !isWordByte(byteAt(s, j)) {
			return j
		}
	}
	return 0
}

func ssnEnd(s string, i int) int {
	if digitRun(s, i, 3) == 3 && byteAt(s, i+3) == '-' && digitRun(s, i+4, 2) == 2 && byteAt(s, i+6) == '-' && digitRun(s, i+7, 4) == 4 && !isWordByte(byteAt(s, i+11)) {
		return i + 11
	}
	return 0
}

func ipv4End(s string, i int) int {
	for k := 0; ; k++ {
		n := digitRun(s, i, 4)
		if n == 0 || n > 3 || n == 3 && (s[i] == '0' || s[i:i+3] > "255") {
			return 0
		}
		i += n
		if k == 3 {
			break
		}
		if byteAt(s, i) != '.' {
			return 0
		}
		i++
	}
	if isWordByte(byteAt(s, i)) {
		return 0
	}
	return i
}

// findIPv4 is the IPv4 addresses. One that ends in .0.0.0 is a network or a version ("Chrome/131.0.0.0"), and no one's.
func findIPv4(s string) [][2]int {
	return slices.DeleteFunc(findNumbers(s, false, ipv4End), func(m [2]int) bool { return strings.HasSuffix(s[m[0]:m[1]], ".0.0.0") })
}

func isIPv4(s string) bool { return s != "" && isDigit(s[0]) && ipv4End(s, 0) == len(s) }

// ibanLengths is how long each country's IBANs are.
var ibanLengths = func() map[string]int {
	m := map[string]int{}
	for _, x := range strings.Fields(`
		AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BI27 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 DJ27 DK18 DO28 EE20 EG29 ES24 FI18 FK18 FO18
		FR27 GB22 GE22 GI23 GL18 GR27 GT28 HN28 HR21 HU28 IE22 IL23 IQ23 IS26 IT27 JO30 KW30 KZ20 LB28 LC32 LI21 LT20 LU20 LV21 LY25 MC27
		MD24 ME22 MK19 MN20 MR27 MT31 MU30 NI28 NL18 NO15 OM23 PK24 PL28 PS29 PT25 QA29 RO24 RS22 RU33 SA24 SC31 SD18 SE24 SI19 SK24 SM27
		SO23 ST25 SV28 TL23 TN24 TR26 UA29 VA22 VG24 XK20 YE30`) {
		m[x[:2]], _ = strconv.Atoi(x[2:])
	}
	return m
}()

// ibanRemainder is the remainder of an IBAN's check: 1 when it is valid.
func ibanRemainder(iban string) int {
	r := 0
	for _, c := range []byte(iban[4:] + iban[:4]) {
		if isUpper(c) {
			r = (r*100 + int(c) - 55) % 97
		} else {
			r = (r*10 + int(c) - '0') % 97
		}
	}
	return r
}

// ibanEnd is where the IBAN that starts at i ends, or 0: of its country's length, with single spaces between, and valid.
func ibanEnd(s string, i int) int {
	if i+4 > len(s) {
		return 0
	}
	length := ibanLengths[s[i:i+2]]
	if length == 0 {
		return 0
	}
	compact := make([]byte, 0, 34)
	for len(compact) < length {
		if len(compact) > 0 && byteAt(s, i) == ' ' {
			i++
		}
		c := byteAt(s, i)
		if !isUpper(c) && !isDigit(c) {
			return 0
		}
		compact = append(compact, c)
		i++
	}
	if isWordByte(byteAt(s, i)) || ibanRemainder(string(compact)) != 1 {
		return 0
	}
	return i
}

func findIBANs(s string) [][2]int {
	var out [][2]int
	for i := 0; i+4 <= len(s); i++ {
		if isDigit(s[i+2]) && isDigit(s[i+3]) && isUpper(s[i]) && isUpper(s[i+1]) && !isWordByte(byteAt(s, i-1)) {
			if end := ibanEnd(s, i); end > 0 {
				out = append(out, [2]int{i, end})
				i = end - 1
			}
		}
	}
	return out
}

// pseudonymIBAN is the pseudonym of an IBAN: its country and layout, other letters and digits, and check digits that fit
// them. ok is false when v is none.
func pseudonymIBAN(v string, stream streamFunc) (string, bool) {
	if end := ibanEnd(v, 0); end == 0 || end != len(v) {
		return "", false
	}
	compact := []byte(strings.ReplaceAll(v, " ", ""))
	b := stream(string(compact), len(compact))
	compact[2], compact[3] = '0', '0'
	for i := 4; i < len(compact); i++ {
		if isUpper(compact[i]) {
			compact[i] = 'A' + b[i]%26
		} else {
			compact[i] = '0' + b[i]%10
		}
	}
	check := 98 - ibanRemainder(string(compact))
	compact[2], compact[3] = '0'+byte(check/10), '0'+byte(check%10)
	return fillIn(v, string(compact), func(c byte) bool { return c != ' ' }), true
}

// fillIn writes the bytes of with, one after the other, over those of v that are.
func fillIn(v, with string, are func(byte) bool) string {
	out := []byte(v)
	n := 0
	for i, c := range out {
		if are(c) {
			out[i] = with[n]
			n++
		}
	}
	return string(out)
}

// isIPv6 reports whether s is an IPv6 address, without a zone or an IPv4 part.
func isIPv6(s string) bool {
	if s == "" || len(s) > 39 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isHex(s[i]) && s[i] != ':' {
			return false
		}
	}
	halves := strings.Split(s, "::")
	if len(halves) > 2 {
		return false
	}
	groups := 0
	for _, h := range halves {
		if h == "" {
			continue
		}
		for _, g := range strings.Split(h, ":") {
			if len(g) < 1 || len(g) > 4 {
				return false
			}
			groups++
		}
	}
	return len(halves) == 2 && groups <= 7 || groups == 8 && len(halves) == 1
}

// findIPv6 is the IPv6 addresses with three groups or more: "::1" and "fe80::1" are no one's.
func findIPv6(s string) [][2]int {
	var out [][2]int
	b := 0
	for i := strings.IndexByte(s, ':'); i >= 0; {
		a := i
		for a > b && isHex(s[a-1]) {
			a--
		}
		for b = i + 1; b < len(s) && (s[b] == ':' || isHex(s[b])); {
			b++
		}
		if b-a >= 7 {
			if s[a] == ':' && s[a+1] != ':' {
				a++
			}
			if s[b-1] == ':' && s[b-2] != ':' {
				b--
			}
			before := isWordByte(byteAt(s, a-1)) || byteAt(s, a-1) == '.'
			after := isWordByte(byteAt(s, b)) || byteAt(s, b) == '.' && isDigit(byteAt(s, b+1))
			if !before && !after && isIPv6(s[a:b]) && len(strings.FieldsFunc(s[a:b], func(c rune) bool { return c == ':' })) >= 3 {
				out = append(out, [2]int{a, b})
			}
		}
		if b+1 >= len(s) {
			break
		}
		next := strings.IndexByte(s[b+1:], ':')
		if next < 0 {
			break
		}
		i = b + 1 + next
	}
	return out
}

func pseudonymIP(v string, stream streamFunc) (string, bool) {
	if isIPv4(v) {
		b := stream(v, 3)
		if b[0] == 0 && b[1] == 0 { // not 10.0.0.0, which is no one's
			b[2] = 1 + b[2]%255
		}
		return fmt.Sprintf("10.%d.%d.%d", b[0], b[1], b[2]), true
	}
	if !isIPv6(v) {
		return "", false
	}
	b := stream(asciiLower(v), 14)
	var out strings.Builder
	out.WriteString("fd00")
	for i := 0; i < len(b); i += 2 {
		fmt.Fprintf(&out, ":%02x%02x", b[i], b[i+1])
	}
	return out.String(), true
}

// localPhoneEnd matches localPhone at i.
func localPhoneEnd(s string, i int) int {
	digits := 0
	for j := i; j < len(s) && j < i+localPhoneMax && digits < 9 && (isDigit(s[j]) || strings.IndexByte(" ().-", s[j]) >= 0); j++ {
		if isDigit(s[j]) {
			digits++
		}
	}
	if digits < 9 {
		return 0
	}
	if m := localPhone.FindString(s[i:min(len(s), i+localPhoneMax)]); m != "" {
		return i + len(m)
	}
	return 0
}

// findLocalPhones is the matches of localPhone that are no piece of something longer: a UUID, a decimal, a version.
func findLocalPhones(s string) [][2]int {
	return slices.DeleteFunc(findNumbers(s, true, localPhoneEnd), func(m [2]int) bool {
		if c := byteAt(s, m[0]-1); c == '-' || c == '.' || c == '+' {
			return true
		}
		if c := byteAt(s, m[1]); c == '-' || c == '.' && isDigit(byteAt(s, m[1]+1)) {
			return true
		}
		d := digitsOf(s[m[0]:m[1]])
		return len(d) < 9 || len(d) < 11 && strings.HasPrefix(d, "00")
	})
}

var twoDigitCode = regexp.MustCompile(`^(?:2[07]|3[0-469]|4[013-9]|5[1-8]|6[0-6]|8[1246]|9[0-58])`)

// callingCodeLength is how many digits a country calling code has.
func callingCodeLength(d string) int {
	switch {
	case strings.HasPrefix(d, "1"), strings.HasPrefix(d, "7"):
		return 1
	case twoDigitCode.MatchString(d):
		return 2
	}
	return 3
}

// areaCodes is an area code in use in North America for each digit that one can start with: most others are no one's.
var areaCodes = [...]string{"212", "312", "415", "512", "617", "713", "818", "917"}

// pseudonymPhone is the pseudonym of a phone number: its layout, its country and the two digits after that (which say
// what kind of number it is, in many countries), so that it is still a phone number of that country to the app that reads
// it. In North America only the first digit of the area code stays.
func pseudonymPhone(v string, stream streamFunc) string {
	d := digitsOf(v)
	zeros, country := 0, 0
	if strings.HasPrefix(d, "00") { // it says what a + does
		zeros = 2
	}
	d = d[zeros:]
	// So do eleven digits or more, unless they start with a 0: many apps leave out the +.
	if zeros > 0 || byteAt(v, strings.IndexAny(v, "+0123456789")) == '+' || len(d) > 10 && d[0] != '0' {
		country = callingCodeLength(d)
	}
	kept := country
	for byteAt(d, kept) == '0' {
		kept++
	}
	b := stream(d, max(len(d), 1))
	out := []byte(d)
	for i := kept; i < len(d); i++ {
		out[i] = '0' + b[i]%10
	}
	if len(d)-kept == 10 && kept == country && (country == 0 || d[0] == '1') && d[kept] >= '2' {
		copy(out[kept:], areaCodes[d[kept]-'2'])
		out[kept+3] = '2' + b[kept+3]%8 // no exchange starts with 0 or 1
	} else if len(d)-kept >= 6 {
		copy(out[kept:], d[kept:kept+2])
	}
	return fillIn(v, strings.Repeat("0", zeros)+string(out), isDigit)
}

// pseudonymCard is the pseudonym of a card number: the four digits that say whose card it is, then others that pass the
// Luhn check.
func pseudonymCard(v string, stream streamFunc) string {
	out := []byte(digitsOf(v))
	b := stream(string(out), max(len(out), 1))
	card, kept := isCard(string(out)), 0
	if card {
		kept = 4
	}
	for i := kept; i < len(out); i++ {
		out[i] = '0' + b[i]%10
	}
	if card { // no shorter card at its start, which would be found in place of the whole
		for _, n := range cardLengths(string(out)) {
			if n < len(out) && luhnValid(string(out[:n])) {
				out[n-1] = '0' + (out[n-1]-'0'+1)%10
			}
		}
	}
	if last := len(out) - 1; last > 0 {
		for d := byte('0'); d <= '9' && !luhnValid(string(out)); d++ {
			out[last] = d
		}
	}
	return fillIn(v, string(out), isDigit)
}

// pseudonymDigits is the pseudonym of an identity number, with its layout: 123456789, "123456789" and "123-45-6789" get
// the same digits.
func pseudonymDigits(v string, stream, numbers streamFunc) string {
	d := digitsOf(v)
	if out, ok := pseudonymNumberText(d, numbers); ok {
		return fillIn(v, out, isDigit)
	}
	out := stream(d, max(len(d), 1))
	for i := range out {
		out[i] = '0' + out[i]%10
	}
	return fillIn(v, string(out), isDigit)
}

const timeSrc = `(?:[T ][0-9]{1,2}:[0-9]{2}(?::[0-9]{2}(?:[.,][0-9]{1,9})?)?(?: ?(?:Z|[+-][0-9]{2}(?::?[0-9]{2})?))?)?`

// yearFirst and yearLast are dates with their two separators, which must be the same, each as a group. noDate is the
// dates that stand for none: MySQL's, Go's, and the last one there is.
var (
	yearFirst = regexp.MustCompile(`^([0-9]{4})(?:([-/.])([0-9]{1,2})([-/.])([0-9]{1,2})|()([0-9]{2})()([0-9]{2}))` + timeSrc + `$`)
	yearLast  = regexp.MustCompile(`^([0-9]{1,2})([-/.])([0-9]{1,2})([-/.])([0-9]{4}|[0-9]{2})$`)
	noDate    = regexp.MustCompile(`^(?:0000-00-00|0001-01-01|9999-12-31)` + timeSrc + `$`)
	yearOnly  = regexp.MustCompile(`^(?:1[89]|2[01])[0-9]{2}$`)
	dayOnly   = regexp.MustCompile(`^[0-9]{1,2}$`)
	monthOnly = regexp.MustCompile(`^(?:0?[1-9]|1[0-2])$`)
)

// pseudonymDate is the pseudonym of a date of birth: another date, written the same way. The day and the month change by
// their value and not by their place, to numbers up to 12, so 03/07/1984 stays the same day as 1984-07-03 whichever of
// the two the app takes for the month. A year or a day by itself becomes another. ok is false when v is no date.
func pseudonymDate(v string, stream streamFunc) (out string, ok bool) {
	if noDate.MatchString(v) {
		return v, true
	}
	if yearOnly.MatchString(v) {
		return strconv.Itoa(1950 + int(stream("year|"+v, 1)[0])%56), true
	}
	if dayOnly.MatchString(v) { // or a year in two digits
		n, _ := strconv.Atoi(v)
		x := int(stream("day|"+strconv.Itoa(n), 1)[0])
		if n > 31 {
			return strconv.Itoa(50 + x%50), true
		}
		return fmt.Sprintf("%0*d", len(v), 1+x%28), true
	}
	var y, a, b, separator string
	first := yearFirst.FindStringSubmatch(v)
	if first != nil && first[2] == first[4] {
		y, separator, a, b = first[1], first[2], first[3]+first[7], first[5]+first[9]
	} else if last := yearLast.FindStringSubmatch(v); last != nil && last[2] == last[4] {
		first = nil
		y, separator, a, b = last[5], last[2], last[1], last[3]
	} else {
		return pseudonymWrittenDate(v, stream)
	}
	year, _ := strconv.Atoi(y)
	x, _ := strconv.Atoi(a)
	z, _ := strconv.Atoi(b)
	low, high := min(x, z), max(x, z)
	if len(y) == 2 {
		if year += 2000; year > 2030 {
			year -= 100
		}
	}
	if low < 1 || low > 12 || high > 31 || first != nil && x > 12 || separator == "" && (year < 1800 || year > 2199) { // eight digits
		return "", false
	}
	s := stream(fmt.Sprintf("%d-%d-%d", year, low, high), 4)
	newYear := 1950 + (int(s[0])<<8|int(s[1]))%56
	newLow := 1 + int(s[2])%12
	newHigh := newLow
	if low != high {
		newHigh = 1 + int(s[3])%12
	}
	part := func(raw string, n int) string {
		if n == low {
			n = newLow
		} else {
			n = newHigh
		}
		return fmt.Sprintf("%0*d", len(raw), n)
	}
	a, b = part(a, x), part(b, z)
	if first != nil {
		date := y + separator + first[3] + first[7] + separator + first[5] + first[9]
		return strconv.Itoa(newYear) + separator + a + separator + b + v[len(date):], true
	}
	if len(y) == 2 {
		newYear %= 100
	}
	return a + separator + b + separator + fmt.Sprintf("%02d", newYear), true
}

var months = strings.Fields("january february march april may june july august september october november december")

var (
	// dayFirst and monthFirst: "12 April 1990", "12th of Apr. 1990", "April 12, 1990". What stands around the day, the month
	// and the year stays.
	dayFirst   = regexp.MustCompile(`^([0-9]{1,2})((?:st|nd|rd|th)?(?: of)?[ -])([A-Za-z]{3,9})([.,]{0,2}[ -])([0-9]{4})$`)
	monthFirst = regexp.MustCompile(`^([A-Za-z]{3,9})(\.? )([0-9]{1,2})((?:st|nd|rd|th)?,? )([0-9]{4})$`)
	// noDay is a year and a month: "1990-04", "04/1990".
	noDay = regexp.MustCompile(`^(?:([0-9]{4})([-/.])([0-9]{1,2})|([0-9]{1,2})([-/.])([0-9]{4}))$`)
)

// monthOf is the number of a month by its name or its first three letters, or 0.
func monthOf(name string) int {
	name = asciiLower(name)
	if name == "sept" {
		return 9
	}
	return 1 + slices.IndexFunc(months, func(m string) bool { return m == name || m[:3] == name })
}

// monthLike is month n written as like is: in full or not, and in the same capitals.
func monthLike(like string, n int) string {
	name := months[n-1]
	if low := asciiLower(like); len(like) <= 4 && low != months[monthOf(like)-1] {
		name = name[:3]
	}
	switch {
	case !strings.ContainsFunc(like, func(c rune) bool { return c >= 'a' }):
		return strings.ToUpper(name)
	case isUpper(like[0]):
		return strings.ToUpper(name[:1]) + name[1:]
	}
	return name
}

// pseudonymWrittenDate is the pseudonym of a date whose month is a word, which is that of the same date in numbers, or of
// a month of a year. ok is false when v is neither.
func pseudonymWrittenDate(v string, stream streamFunc) (out string, ok bool) {
	named := dayFirst.FindStringSubmatch(v)
	day, month, year := 1, 3, 5
	if named == nil {
		named = monthFirst.FindStringSubmatch(v)
		day, month = 3, 1
	}
	if named != nil {
		n := monthOf(named[month])
		if n == 0 {
			return "", false
		}
		iso, ok := pseudonymDate(fmt.Sprintf("%s-%02d-%02s", named[year], n, named[day]), stream)
		if !ok {
			return "", false
		}
		parts := strings.Split(iso, "-")
		newMonth, _ := strconv.Atoi(parts[1])
		if len(named[day]) == 1 {
			parts[2] = strings.TrimPrefix(parts[2], "0")
		}
		named[year], named[month], named[day] = parts[0], monthLike(named[month], newMonth), parts[2]
		return strings.Join(named[1:], ""), true
	}
	m := noDay.FindStringSubmatch(v)
	if m == nil {
		return "", false
	}
	year, month = 1, 3
	if m[1] == "" {
		year, month = 6, 4
	}
	n, _ := strconv.Atoi(m[month])
	if !yearOnly.MatchString(m[year]) || n < 1 || n > 12 {
		return "", false
	}
	m[year] = strconv.Itoa(1950 + int(stream("year|"+m[year], 1)[0])%56)
	m[month] = fmt.Sprintf("%0*d", len(m[month]), 1+int(stream("month|"+strconv.Itoa(n), 1)[0])%12)
	return strings.Join(m[1:], ""), true
}

// pseudonymMonth is the month of a date of birth. ok is false when v is no number of a month.
func pseudonymMonth(v string, stream streamFunc) (out string, ok bool) {
	if !monthOnly.MatchString(v) {
		return "", false
	}
	n, _ := strconv.Atoi(v)
	return fmt.Sprintf("%0*d", len(v), 1+int(stream("month|"+strconv.Itoa(n), 1)[0])%12), true
}

var (
	twoNumbers = regexp.MustCompile(`[0-9][ ,;]`)
	decimal    = regexp.MustCompile(`[+-]?[0-9]+\.[0-9]+`)
)

// pseudonymDegrees is the pseudonym of one number of degrees, or of two in a text ("51.5074, -0.1278").
func pseudonymDegrees(v string, stream streamFunc) string {
	if !twoNumbers.MatchString(v) {
		return pseudonymNumber(v, stream, true)
	}
	return decimal.ReplaceAllStringFunc(v, func(n string) string { return pseudonymNumber(n, stream, true) })
}

var plainNumber = regexp.MustCompile(`^([+-]?)([0-9]+)(?:\.([0-9]+))?$`)

// pseudonymNumber is the pseudonym of a number, as text (8.5): as many digits, smaller where the first one allows, so
// that it fits the app's type. A coordinate stays one: a whole part from 100 becomes at most 179, and there is a
// fraction, which is what says that it is one (8.1).
func pseudonymNumber(text string, stream streamFunc, coordinate bool) string {
	m := plainNumber.FindStringSubmatch(text)
	if m == nil {
		return "0" // it is written with an exponent
	}
	fraction := strings.TrimRight(m[3], "0")
	if coordinate && fraction == "" && m[3] != "" {
		fraction = "0"
	}
	whole := len(m[2])
	digits := []byte(m[2] + fraction)
	first := slices.IndexFunc(digits, func(c byte) bool { return c != '0' })
	if first < 0 {
		if coordinate {
			return "0.1"
		}
		return "0"
	}
	end := min(first+15, len(digits)) // of the digits that count
	b := stream(string(digits[first:end]), 15)
	for i := first; i < len(digits); i++ {
		switch at := i - first; {
		case at == 0 && digits[i] > '1':
			digits[i] = '1' + b[0]%(digits[i]-'1')
		case at == 0:
		case at < 15:
			digits[i] = '0' + b[at]%10
		default:
			digits[i] = '0'
		}
	}
	if coordinate && whole == 3 && first == 0 {
		digits[1] = '0' + b[1]%8
	}
	if fraction == "" {
		// Not a card number by chance: 8.2 would replace it again.
		if isCard(string(digits)) {
			at := min(whole, 15) - 1
			digits[at] = '0' + (digits[at]-'0'+1)%10
		}
		return m[1] + string(digits)
	}
	out := m[1] + string(digits[:whole])
	if end > whole {
		if digits[end-1] == '0' {
			digits[end-1] = '1'
		}
		out += "." + string(digits[whole:end])
	}
	return out
}

var wholeNumber = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.([0-9]+))?$`)

// pseudonymNumberText is the pseudonym of a text that a number could be written as, which is that number's: a driver
// gives as text what a request has as a number. ok is false for any other text, and for more digits than every language's
// numbers can hold.
func pseudonymNumberText(v string, numbers streamFunc) (out string, ok bool) {
	m := wholeNumber.FindStringSubmatch(v)
	if m == nil || len(digitsOf(v)) > 15 {
		return "", false
	}
	out = pseudonymNumber(v, numbers, false)
	if m[1] == "" {
		return out, true
	}
	whole, fraction, _ := strings.Cut(out, ".")
	return whole + "." + fraction + strings.Repeat("0", len(m[1])-len(fraction)), true // "12.50" is 12.5
}

// findPersonal is the personal data of a text, left to right. Each kind is looked for in what the kinds before it left,
// so no part is taken twice and the order is the same for a text and for its pseudonym. masking: also email pseudonyms,
// as the masker does (2.5).
func findPersonal(s string, masking bool) []personal {
	at, digit := strings.IndexByte(s, '@') >= 0, strings.ContainsAny(s, "0123456789")
	if !at && !digit {
		return nil
	}
	var found []personal
	pieces := [][2]int{{0, len(s)}}
	take := func(kind string, find func(string) [][2]int) {
		var left [][2]int
		for _, p := range pieces {
			last := p[0]
			for _, m := range find(s[p[0]:p[1]]) {
				from, to := p[0]+m[0], p[0]+m[1]
				found = append(found, personal{from, to, kind})
				if from-last >= 6 { // no kind is shorter
					left = append(left, [2]int{last, from})
				}
				last = to
			}
			if p[1]-last >= 6 {
				left = append(left, [2]int{last, p[1]})
			}
		}
		pieces = left
	}
	numbers := func(end func(string, int) int) func(string) [][2]int {
		return func(s string) [][2]int { return findNumbers(s, false, end) }
	}
	if at {
		if masking && strings.Contains(s, "@example.net") {
			take("email", func(s string) [][2]int { return allMatches(emailPseudonym, s) })
		}
		take("email", findEmails)
	}
	if strings.Contains(s, "%40") {
		take("email", findEncodedEmails)
	}
	if digit {
		if strings.IndexByte(s, '+') >= 0 {
			take("phone", findPhones)
		}
		take("iban", findIBANs)
		take("card", numbers(cardEnd))
		if strings.IndexByte(s, '-') >= 0 {
			take("ssn", numbers(ssnEnd))
		}
		if strings.IndexByte(s, '.') >= 0 {
			take("ip", findIPv4)
		}
		if strings.IndexByte(s, ':') >= 0 {
			take("ip", findIPv6)
		}
		take("phone", findLocalPhones)
	}
	inOrder := func(i, j int) bool { return found[i].from < found[j].from }
	sort.SliceStable(found, inOrder)
	if strings.IndexByte(s, '<') >= 0 {
		all := len(found)
		for i, f := range found[:all] {
			if f.kind != "email" || byteAt(s, f.from-1) != '<' {
				continue
			}
			end := 0 // of the personal data before it
			if i > 0 {
				end = found[i-1].to
			}
			if from, to := nameBefore(s, f.from-1, end); from < to && (i == 0 || found[i-1].to <= from) {
				found = append(found, personal{from, to, "text"})
			}
		}
		if len(found) > all {
			sort.SliceStable(found, inOrder)
		}
	}
	return found
}

// nameBefore is whose address follows at i, where its "<" is, as offsets: Ada Quill <ada@x.io>, "Quill, Ada" <ada@x.io>.
// end is that of the personal data before it.
func nameBefore(s string, i, end int) (from, to int) {
	for i > 0 && s[i-1] == ' ' {
		i--
	}
	if byteAt(s, i-1) == '"' {
		i--
		from = i
		for from > 0 && strings.IndexByte("\"<>\\\n", s[from-1]) < 0 {
			from--
		}
		if byteAt(s, from-1) == '"' && strings.ContainsFunc(s[from:i], func(c rune) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= 0xc0 }) {
			return from, i
		}
		return 0, 0
	}
	var starts []int // of the words, the last one first
	for to := i; len(starts) < 4; {
		a := to
		for a > end {
			c, size := utf8.DecodeLastRuneInString(s[:a])
			if !isNameLetter(c) {
				break
			}
			a -= size
		}
		if a == to || isWordByte(byteAt(s, a-1)) {
			break
		}
		starts = append(starts, a)
		if byteAt(s, a-1) != ' ' {
			break
		}
		to = a - 1
	}
	if len(starts) == 0 || !isCapitalAt(s, starts[0]) {
		return 0, 0
	}
	for !isCapitalAt(s, starts[len(starts)-1]) {
		starts = starts[:len(starts)-1]
	}
	from = starts[len(starts)-1]
	before := from
	for before > 0 && s[before-1] == ' ' {
		before--
	}
	// A word by itself is a name where nothing else is said: "Ada <ada@x.io>, Bob <bob@x.io>".
	if len(starts) > 1 || before == 0 || strings.IndexByte(",;:\"\n", s[before-1]) >= 0 {
		return from, i
	}
	return 0, 0
}

// withoutPersonal is what of s is no personal data. A test of what a value looks like is made on this, so its pseudonym
// gives the same answer.
func withoutPersonal(s string) string {
	var out strings.Builder
	last := 0
	for _, f := range findPersonal(s, true) {
		out.WriteString(s[last:f.from])
		last = f.to
	}
	return out.String() + s[last:]
}

func allMatches(re *regexp.Regexp, s string) [][2]int {
	var out [][2]int
	for _, m := range re.FindAllStringIndex(s, -1) {
		out = append(out, [2]int{m[0], m[1]})
	}
	return out
}
