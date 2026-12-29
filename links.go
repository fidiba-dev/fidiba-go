package fidiba

import (
	"regexp"
	"slices"
	"strings"
)

// Links that let whoever has them in (algorithms.md 8.2 "Links"): a password reset, an invitation, a sign-in by email. The
// address says what it is, and the token in it has no name of its own.

var (
	// mayBeLink is what every address of such a link holds, in any case, or an escape that can hide it.
	mayBeLink = foldedNeedles("reset recover verif confirm activat invit magic unsubscri passw token log sign join accept share otp regist valid authent unlock %")
	// fileSchemes address files and code, which have names of their own.
	fileSchemes = toSet("file webpack webpack-internal node jar classpath vite")
	// redirectNames name a parameter with where to go next, or who asks: what the address is for says nothing of the ids in it.
	redirectNames = toSet(`
		next redirect redirecturl redirecturi redirectto return returnto returnurl returnuri continue continueurl
		callbackurl goto dest destination back backurl
		clientid appid gclid fbclid msclkid utmsource utmmedium utmcampaign utmterm utmcontent utmid`)
	// fileName is the end of a file's name, which can be as long and varied as a token. With the place in it, as a stack
	// has it.
	fileName = regexp.MustCompile(`\.[A-Za-z][A-Za-z0-9]{0,4}(?::[0-9]+)*$`)
)

// addressEnds are what ends an address in a text.
const addressEnds = " \t\n\r\f\"'<>`\\"

// indexAny is where one of chars is in s[from:to], or to.
func indexAny(s string, from, to int, chars string) int {
	for from < to && strings.IndexByte(chars, s[from]) < 0 {
		from++
	}
	return from
}

// hasLinkToken reports whether a run of text can be a token. In a random run some letter stands beside a digit: in "10-ways-to-improve-your-sql" and
// "newsletter-2026-12" none does.
func hasLinkToken(text string) bool {
	for _, run := range strings.FieldsFunc(text, notVisible) {
		if len(run) >= 16 && varied(run) && letterByDigit(run) {
			return true
		}
	}
	return false
}

func letterByDigit(s string) bool {
	for i := 1; i < len(s); i++ {
		if isASCIILetter(s[i-1]) && isDigit(s[i]) || isDigit(s[i-1]) && isASCIILetter(s[i]) {
			return true
		}
	}
	return false
}

// isLinkToken reports whether a decoded part of an address, without a "/", is a token. The personal data in it is left out: a pseudonym can
// look like one where the value did not (2.5).
func isLinkToken(text string) bool {
	return len(text) >= 16 && hasLinkToken(text) && hasLinkToken(withoutPersonal(text)) && !fileName.MatchString(text)
}

// withoutLinkTokens is a decoded value of a link's parameter with each token in it replaced: it can be an address too,
// "/orders/2026/december".
func withoutLinkTokens(v string, replaced func(token string) string) string {
	if len(v) < 16 {
		return v
	}
	parts := strings.Split(v, "/")
	for i, part := range parts {
		if isLinkToken(part) {
			parts[i] = replaced(part)
		}
	}
	return strings.Join(parts, "/")
}

// judgeParameter says of a decoded parameter whether a token in its value is one of a link, and whether those after it are.
// known: something before it has said so.
func judgeParameter(name, value string, known bool) (own, after bool) {
	redirect := redirectNames[normName(name)]
	// An address in it says what it is for itself: "?next=/reset/...".
	own = known && !redirect || saysLink(name) || strings.Contains(value, "/") && slices.ContainsFunc(strings.Split(value, "/"), saysLink)
	return own, known || !redirect && saysLinkNext(value)
}

// partEnd is where the part of an address from i on ends, at a "/", also one that was escaped, and where the next one starts.
func partEnd(s string, i, b int) (end, next int) {
	for ; i < b; i++ {
		if s[i] == '/' {
			return i, i + 1
		}
		if s[i] == '%' && i+2 < b && s[i+1] == '2' && s[i+2]|0x20 == 'f' {
			return i, i + 3
		}
	}
	return b, b + 1
}

// saysLink reports whether a decoded part of an address, less the personal data in it, says that the link lets whoever has it
// in: a pseudonym has another length and other letters (2.5).
func saysLink(text string) bool {
	if strings.Contains(text, "@") {
		text = withoutPersonal(text)
	}
	return isLinkWord(text)
}

// saysLinkNext reports whether a parameter's value says so for those after it: "?page=reset&t=...". Not a sentence, which is
// no longer as long once its links and codes are replaced (2.5).
func saysLinkNext(value string) bool {
	return !strings.ContainsAny(value, " \t\n\r\f") && slices.ContainsFunc(strings.Split(value, "/"), saysLink)
}

var sharedFiles = regexp.MustCompile(`/(?:usr|\.?local)/$`)

// linkTokens adds the tokens of s[i:b], a path with its query and fragment: those that stand after a word that says what the
// link is for. known: something else has said so. says is whether anything has.
func linkTokens(s string, i, b int, known bool, out [][2]int) (tokens [][2]int, says bool) {
	add := func(from, to int) {
		for to > from && strings.IndexByte(".,;:!?)]}*", s[to-1]) >= 0 {
			to--
		}
		for from <= to-16 { // a value can be an address too: "%2Forders%2F2026%2Fdecember"
			end, next := partEnd(s, from, to)
			if isLinkToken(lenientDecode(s[from:end])) {
				out = append(out, [2]int{from, end})
			}
			from = next
		}
	}
	for ; i < b; i++ {
		for {
			from := i
			i = indexAny(s, from, b, "/?#")
			if known {
				add(from, i)
			} else {
				part := s[from:i]
				known = saysLink(lenientDecode(part)) && !(part == "share" && sharedFiles.MatchString(s[max(0, from-8):from])) // not /usr/share/...
			}
			if i >= b || s[i] != '/' {
				break
			}
			i++
		}
		// Its parameters, up to the end or to an address in the fragment, which is read like this one: "/#/reset/...".
		for i < b && !strings.HasPrefix(s[i:], "#/") && !strings.HasPrefix(s[i:], "#!/") {
			from := i + 1
			i = indexAny(s, from, b, "?&#;")
			value, name := from, ""
			if end := indexAny(s, from, i, "="); end < i {
				value, name = end+1, lenientDecode(s[from:end])
			}
			var own bool
			if own, known = judgeParameter(name, lenientDecode(s[value:i]), known); own {
				add(value, i)
			}
		}
	}
	return out, known
}

// httpHost is the start of an address on the web, which says nothing of what it is for.
var httpHost = regexp.MustCompile(`(?i)^https?://[^/?#]*`)

// isLinkAddress reports whether the words of an address, up to its query, say that it lets whoever has it in.
func isLinkAddress(address string) bool {
	if !mayBeLink.in(address) {
		return false
	}
	_, says := linkTokens(address, len(httpHost.FindString(address)), len(address), false, nil)
	return says
}

// linkTokensOfPath is the tokens of a URL's path, which starts at 0. known: what stands before it in the URL says what the
// link is for.
func linkTokensOfPath(path string, known bool) [][2]int {
	if !known && !mayBeLink.in(path) {
		return nil
	}
	tokens, _ := linkTokens(path, 0, len(path), known, nil)
	return tokens
}

// findLinkTokens is the tokens of the links in a text, left to right. known: it is the value of a field such as
// "invite_url".
func findLinkTokens(s string, known bool) [][2]int {
	if !strings.Contains(s, "/") || !known && !mayBeLink.in(s) {
		return nil
	}
	var out [][2]int
	for i := 0; i < len(s); i++ {
		if i = indexAny(s, i, len(s), "/"); i == len(s) {
			break
		}
		from, name := i, ""
		switch {
		case i > 0 && s[i-1] == ':' && byteAt(s, i+1) == '/': // https://x.io/...
			scheme := i - 1
			for scheme > 0 && (isWordByte(s[scheme-1]) && s[scheme-1] != '_' || strings.IndexByte("+.-", s[scheme-1]) >= 0) {
				scheme--
			}
			name = asciiLower(s[scheme : i-1])
			from = i + 2
		case i > 0 && strings.IndexByte(" \t\n\r\f\"'`(=>[,", s[i-1]) < 0: // not "GET /reset/..." or href="/reset/..."
			continue
		}
		i = indexAny(s, max(from, i+1), len(s), addressEnds) // an address in this one is part of it
		// A host is no token. In an app's own link ("shop://reset/...") it is a word like the others.
		if name == "http" || name == "https" {
			from = indexAny(s, from, i, "/?#")
		}
		if !fileSchemes[name] {
			out, _ = linkTokens(s, from, i, known, out)
		}
	}
	return out
}

// scanTold replaces the secrets that only the words around them show: the tokens of links, and codes in sentences (8.2).
// link: the field that s is the value of says so.
func (r *Redactor) scanTold(s, was string, link bool) string {
	d := unescapeIfNeeded(s)
	text := s
	if d != nil {
		text = d.text
	}
	var found []replacement
	for _, m := range findLinkTokens(text, link) {
		r.carry(text[m[0]:m[1]], "[secret:token]", "")
		found = append(found, replacement{m[0], m[1], "[secret:token]"})
	}
	if !link {
		tokens := found
		before := text
		if was != s {
			before = readText(was)
		}
		for _, t := range findTold(text, before) {
			if !slices.ContainsFunc(tokens, func(m replacement) bool { return m.from < t.to && t.from < m.to }) {
				found = append(found, replacement{t.from, t.to, "[secret:" + t.text + "]"})
			}
		}
	}
	if d != nil {
		for i, f := range found {
			found[i].from, found[i].to = d.rawAt(f.from), d.rawAt(f.to)
		}
	}
	return splice(s, found)
}
