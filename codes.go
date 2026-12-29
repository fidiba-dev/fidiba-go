package fidiba

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// One-time codes and passwords that a sentence tells (algorithms.md 8.2 "Codes in sentences"): "Your verification code is
// 482913", "482913 es tu código", "Ihr Code lautet: 482 913". Only the value goes.

// codeNounList is what a code or a password is called, in plain small letters. Of two that start at one
// place the first counts. German and its neighbours write the kind in front, in one word.
var codeNounList = func() []string {
	nouns := strings.Fields("passcode password_monouso password passwort kennwort einmalpasswort einmalkennwort contrasena senha mot_de_passe_a_usage_unique mot_de_passe wachtwoord losenordet losenord adgangskoden adgangskode passordet passord heslo haslo kata_sandi")
	for _, kind := range strings.Fields(`
		bestatigungs sicherheits verifizierungs anmelde zugangs verificatie beveiligings bevestigings inlog verifierings engangs
		einmal verifikations verifiserings bekraftelses bekraftelse bekreftelses sikkerheds sikkerhets sakerhets`) {
		nouns = append(nouns, kind+"code", kind+"koden", kind+"kode", kind+"kod")
	}
	nouns = append(nouns, strings.Fields("codigo codice code koden kode kod otp pin код пароль 验证码 驗證碼 校验码 密码 密碼 認証コード 確認コード パスワード 인증번호 인증코드 인증_번호 인증_코드 확인코드 확인_코드 보안코드 보안_코드 비밀번호")...)
	for i, n := range nouns {
		nouns[i] = strings.ReplaceAll(n, "_", " ")
	}
	return nouns
}()

// codeNouns is that list by the first letter.
var codeNouns = func() map[rune][][]rune {
	out := map[rune][][]rune{}
	for _, n := range codeNounList {
		r := []rune(n)
		out[r[0]] = append(out[r[0]], r)
	}
	return out
}()

var (
	passwordNouns = toSet("password passwort kennwort einmalpasswort einmalkennwort contrasena senha motdepasse wachtwoord losenord losenordet adgangskode adgangskoden passord passordet heslo haslo katasandi пароль 密码 密碼 パスワード 비밀번호")
	// anyCode are nouns of many kinds of codes: what stands before them decides.
	anyCode = toSet("codigo codice code koden kode kod код")
	// noCode say right before such a noun that it is no secret: "error code 404123".
	noCode = toSet(`
		error err errno status exit zip postal postale post area country product item sku promo promotion promotional discount
		coupon voucher gift offer response return reason sort bar qr source order tracking currency language lang http
		https result color colour hex state airport iata dialing dial calling branch bank swift bic routing tax vat
		company sic naics cpt icd hs tariff region city county station department dept class course morse
		machine byte op key scan char character unicode ascii event message fault failure trouble dtc reference ref
		referral model part job cost unit project stock store shop hsn sac material customer supplier vendor fund
		producto pedido articulo cliente barras descuento referencia produto desconto erro produit commande erreur client article suivi reduction prodotto ordine errore sconto seguimiento`)
	// codeOf say near such a noun that it is a secret, whatever the code looks like.
	codeOf = toSet(`
		verification verify confirmation confirm security login signin sign log access auth authentication authorization
		authorisation one onetime temporary otp 2fa mfa factor your reset recovery backup activation invitation unlock
		pairing device sms votre verificacion seguridad acceso confirmacion tu su verificacao seguranca acesso seu sua
		tuo verifica sicurezza accesso ihr dein securite connexion validation validacion din ditt vas tvuj twoj anda
		verifikasi weryfikacyjny weryfikacji logowania potwierdzajacy ваш подтверждения проверки доступа
		temporal temporaire temporaria temporario temporanea temporaneo provisional provisoire provisoria provisorio temporales midlertidig midlertidigt tillfalligt tymczasowe docasne sementara acces authentification identification je jouw uw ton teu suo твой digit`)
	// codeFailed say, after such a word, that a code is what went wrong: "Access denied, code 1045".
	codeFailed = toSet("failed failure denied error invalid rejected refused unauthorized unauthorised declined exited returned terminated stopped closed bounced crashed aborted killed ended timed finished could")
	// codeOfNext say so only right before the noun: "SMS code 4829", not "SMS not delivered, code 30007".
	codeOfNext = toSet("log sms device reset")
	// codeTells stand between a value and what it is.
	codeTells = toSet("is was are as est es e er je adalah ist lautet lautar ar jest ni below это 是 为 為 は 는 은")
	// codeChanged stand between a password and one of codeTells or "to": "your password has been reset to: x".
	codeChanged = toSet("has been was now set reset changed updated new nuevo nueva nouveau nouvelle novo nova nuovo nuova neues")
	// polishNouns are nouns of Polish, whose "to" is "is".
	polishNouns = toSet("kod haslo")
	// codeKindOf and codeFor stand before the words that say what kind of code it is, or whose: "code de vérification",
	// "code for Acme".
	codeKindOf = toSet("de di da do du d la of")
	codeFor    = toSet("for from at to pour para per fur zum zur voor till til dla для")
)

const (
	// codeStepsMax is one more than the most words between a noun and its value, codeTagsMax the most tags there (an email made
	// of tables has many), and codeBackMax the most words between a value and the noun after it.
	codeStepsMax = 12
	codeTagsMax  = 64
	codeBackMax  = 8
	// codeTagMax is the longest tag that is passed over on the way back.
	codeTagMax = 32
	// codeNamedMax is one more than the most words of a name after one of codeFor: "code to finish signing in to Acme Travel is".
	codeNamedMax = 8
	// codeBrandMax is the most words of a name right after a noun of French, Italian, Portuguese or Spanish: "tu código
	// Acme Travel es".
	codeBrandMax = 3
	// The longest word that is looked at, and the longest password: languages without spaces have a word as long as a
	// sentence.
	codeWordMax     = 64
	codePasswordMax = 128
)

// Every text with a code or a password holds one of these: nearly all have none, and looking for that is much faster.
var (
	mayTell        = foldedNeedles("code digo codice kod otp pin passw passo kennwort contrase senha wachtwoord losenord heslo haslo", "mot de", "sandi")
	mayTellForeign = strings.Fields("lösenord hasło kód код пароль 码 碼 密 コード パスワード 인증 비밀 코드")
)

// needles are texts in small letters by their first one, to look for in any case.
type needles [128][]string

func foldedNeedles(words string, more ...string) *needles {
	var n needles
	for _, w := range append(strings.Fields(words), more...) {
		n[w[0]] = append(n[w[0]], w)
	}
	return &n
}

// in reports whether s holds one of them.
func (n *needles) in(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUpper(c) {
			c |= 0x20
		}
		if c >= utf8.RuneSelf || n[c] == nil {
			continue
		}
		for _, w := range n[c] {
			if len(s)-i >= len(w) && asciiEqualFold(s[i:i+len(w)], w) {
				return true
			}
		}
	}
	return false
}

// asciiEqualFold reports whether s is low, which has small letters only, in any case.
func asciiEqualFold(s, low string) bool {
	for i := 0; i < len(low); i++ {
		c := s[i]
		if isUpper(c) {
			c |= 0x20
		}
		if c != low[i] {
			return false
		}
	}
	return true
}

func canTell(s string) bool {
	if !strings.ContainsAny(s, "0123456789") {
		return false
	}
	if mayTell.in(s) {
		return true
	}
	if isASCII(s) {
		return false
	}
	low := strings.Map(unicode.ToLower, s)
	for _, w := range mayTellForeign {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

// codeMark is a space, a quote, an arrow, a mark or an emoji from U+0080: « » “ ” – … → 。 ：
func codeMark(c rune) bool {
	return c >= 0x80 && c <= 0xa8 || c == 0xab || c == 0xb7 || c == 0xbb || c >= 0x2000 && c <= 0x206f || c >= 0x2190 && c <= 0x2bff || c >= 0x3000 && c <= 0x303f ||
		c >= 0xfe00 && c <= 0xfe0f || c >= 0x1f000 && c <= 0x1fbff ||
		c >= 0xff00 && c <= 0xff0f || c >= 0xff1a && c <= 0xff20
}

// told is a value in a text, as offsets of its characters, and whether it has six digits: the form that hardly any other
// number after "code" has.
type told struct {
	from, to int
	six      bool
}

// sentence is a text by its characters, and in plain small letters.
type sentence struct{ s, low []rune }

func runeAt(s []rune, i int) rune {
	if i < 0 || i >= len(s) {
		return -1
	}
	return s[i]
}

func digitRune(c rune) bool   { return c >= '0' && c <= '9' }
func capitalRune(c rune) bool { return c >= 'A' && c <= 'Z' }

// wordRune reports whether a character is a letter or a digit of any language, or a "_".
func wordRune(c rune) bool {
	if c < utf8.RuneSelf {
		return c >= 0 && isWordByte(byte(c))
	}
	return !codeMark(c)
}

// unspaced reports whether languages that put no spaces between words have the character: a number can follow it directly.
func unspaced(c rune) bool { return c >= 0x2e80 }

func codeSpace(c rune) bool { return c == ' ' || c >= '\t' && c <= '\r' && c != '\v' }

func (t *sentence) digits(i int) int {
	n := 0
	for digitRune(runeAt(t.s, i+n)) {
		n++
	}
	return n
}

// tellsUnspaced reports whether c is one of codeTells that stand in one word with what is around them.
func tellsUnspaced(c rune) bool { return c == '是' || c == '为' || c == '為' }

// groups is the length of a code in two groups at i, X7K-P2M or 4829-1374, or 0.
func (t *sentence) groups(i int) int {
	digit := false
	group := func(i int) int {
		n := 0
		for c := runeAt(t.s, i); n < 5 && (digitRune(c) || capitalRune(c)); c = runeAt(t.s, i+n) {
			digit = digit || digitRune(c)
			n++
		}
		return n
	}
	a := group(i)
	if a < 3 || runeAt(t.s, i+a) != '-' {
		return 0
	}
	b := group(i + a + 1)
	if b < 3 || !digit {
		return 0
	}
	return a + 1 + b
}

// codeAt is the code that starts at i: 482913, "482 913", G-482913, X7K9P2 or X7K-P2M. Not a piece of a date, a longer number or
// a file's name.
func (t *sentence) codeAt(i int) (told, bool) {
	k := i
	for k < i+3 && capitalRune(runeAt(t.s, k)) {
		k++
	}
	if k > i && runeAt(t.s, k) == '-' && t.digits(k+1) >= 4 {
		i = k + 1
	}
	n := t.digits(i)
	six := n == 6
	if c := runeAt(t.s, i+3); n == 3 && (c == ' ' || c == '-') && t.digits(i+4) == 3 {
		n, six = 7, true
	} else if g := t.groups(i); g > 0 {
		n, six = g, false
	} else {
		mixed, digit := n, n > 0
		for mixed <= 10 && (digitRune(runeAt(t.s, i+mixed)) || capitalRune(runeAt(t.s, i+mixed))) {
			digit = digit || digitRune(t.s[i+mixed])
			mixed++
		}
		if mixed > n {
			if mixed < 5 || mixed > 10 || !digit {
				return told{}, false
			}
			n, six = mixed, false
		} else if n < 4 || n > 8 {
			return told{}, false
		}
	}
	to := i + n
	next := runeAt(t.s, to)
	if next >= 0 && next < utf8.RuneSelf && wordRune(next) {
		return told{}, false
	}
	switch next {
	case ' ', '.', ',', ':':
		if digitRune(runeAt(t.s, to+1)) && !t.addressAt(to+1) {
			return told{}, false
		}
	case '-', '/':
		if wordRune(runeAt(t.s, to+1)) {
			return told{}, false
		}
	}
	return told{i, to, six}, true
}

// addressAt reports whether an address of mail or of IPv6 starts with the digit at i, as its pseudonym may not:
// "482913 48291374@qq.com", "482913 2a02:8108::1".
func (t *sentence) addressAt(i int) bool {
	if end := t.hexadecimals(i, 1); runeAt(t.s, end) == ':' && runeAt(t.s, t.hexadecimals(end+1, 1)) == ':' {
		return true
	}
	ascii := func(c rune) bool { return c >= 0 && c < utf8.RuneSelf && wordRune(c) }
	at := i + 1
	for at <= i+63 && (ascii(runeAt(t.s, at)) || runeAt(t.s, at) >= 0 && strings.ContainsRune(".%+-", runeAt(t.s, at))) {
		at++
	}
	return runeAt(t.s, at) == '@' && ascii(runeAt(t.s, at+1))
}

// hexadecimals is where up to four hexadecimal digits that start at i end, or that end before i start when by is -1.
func (t *sentence) hexadecimals(i, by int) int {
	at := func(i int) rune {
		if by < 0 {
			i--
		}
		return runeAt(t.s, i)
	}
	for n := 0; n < 4 && at(i) >= 0 && strings.ContainsRune("0123456789ABCDEFabcdef", at(i)); n++ {
		i += by
	}
	return i
}

// ipv6Before reports whether an IPv6 address ends before i: its last digit is no part of a longer number.
func (t *sentence) ipv6Before(i int) bool {
	i = t.hexadecimals(i, -1)
	return runeAt(t.s, i-1) == ':' && runeAt(t.s, t.hexadecimals(i-1, -1)-1) == ':'
}

// codeBefore is the code that ends at e, of digits only.
func (t *sentence) codeBefore(e int) (told, bool) {
	digit := func(i int) bool { return digitRune(runeAt(t.s, i)) }
	from := e
	for digit(from - 1) {
		from--
	}
	six := e-from == 6
	if c := runeAt(t.s, from-1); e-from == 3 && (c == ' ' || c == '-') && digit(from-2) && digit(from-3) && digit(from-4) {
		from, six = from-4, true
	} else if e-from < 4 || e-from > 8 {
		return told{}, false
	}
	switch before := runeAt(t.s, from-1); {
	case before < 0:
	case wordRune(before), strings.ContainsRune(".,:/$€£#", before), before == ' ' && digit(from-2) && !t.ipv6Before(from-1), before == '-' && !capitalRune(runeAt(t.s, from-2)):
		return told{}, false
	}
	return told{from, e, six}, true
}

// noPassword is what stands after "Password changed:" and is none: when it was, or a page about it.
var noPassword = regexp.MustCompile(`^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|(?i:https?)://)`)

// passwordAt is the password that starts at i, with a digit and more than a number in it, less the personal data.
func (t *sentence) passwordAt(i int) (told, bool) {
	to := i
	for to < len(t.s) && !codeSpace(t.s[to]) && !strings.ContainsRune("<>\"'`,;", t.s[to]) {
		if to++; to-i > codePasswordMax {
			return told{}, false
		}
	}
	for to > i && strings.ContainsRune(".!?)]", t.s[to-1]) {
		to--
	}
	value := string(t.s[i:to])
	if to-i < 6 || value[0] == '[' || strings.Contains(value, "[secret:") || noPassword.MatchString(value) || isProse(value) {
		return told{}, false
	}
	own := withoutPersonal(value)
	ok := utf8.RuneCountInString(own) >= 6 && hasDigit(own) && strings.Trim(own, "0123456789.,:%/-") != ""
	return told{i, to, false}, ok
}

// wordsBefore calls do with the words that end before i, nearest first, up to the start of the sentence, each with where it
// starts, until do says to stop.
func (t *sentence) wordsBefore(i int, do func(word string, from int) (more bool)) {
	for {
		for i > 0 && !wordRune(t.low[i-1]) {
			if i--; strings.ContainsRune(".!?;<>", t.low[i]) {
				return
			}
		}
		if i <= 0 {
			return
		}
		end := i
		for i > 0 && wordRune(t.low[i-1]) {
			if i--; end-i > codeWordMax {
				return
			}
		}
		if !do(string(t.low[i:end]), i) {
			return
		}
	}
}

// after is the value after the noun that ends at i. sure: the noun, or a word before it, says that its codes are secrets.
func (t *sentence) after(i int, noun string, sure bool) (told, bool) {
	none := told{}
	password := passwordNouns[noun]
	tells, changed := false, false
	named := 0    // words of a name that can still follow: "code for Acme Travel is"
	kind := false // the next word says what kind of code it is: "code for product 12", "código de pedido"
	brand := noun == "codigo" || noun == "codice" || noun == "code" && i >= 10 && string(t.low[i-10:i-4]) == "votre "
	of := false // one of codeKindOf was there: the name of who sent it can follow, "código de verificación de Acme"
	start, tags := i, 0
	for step := 0; step < codeStepsMax && i < len(t.s); step++ {
		from := i
		for i < len(t.s) && (codeSpace(t.s[i]) || strings.ContainsRune(":=*\"'`)(", t.s[i]) || codeMark(t.s[i]) || t.s[i] == '[' && digitRune(runeAt(t.s, i+1))) {
			if t.s[i] == ':' || t.s[i] == '=' || t.s[i] == '：' {
				tells, named = true, 0
			}
			i++
		}
		c := runeAt(t.s, i)
		if c == '<' {
			end := i + 1
			for end < len(t.s) && t.s[end] != '>' && t.s[end] != '<' {
				end++
			}
			if tags++; runeAt(t.s, end) != '>' || tags > codeTagsMax {
				return none, false
			}
			i = end + 1
			step--
			continue
		}
		if c == '-' && i > from && runeAt(t.s, i+1) == ' ' {
			i++
			continue
		}
		if i == start && c >= 0 && c < utf8.RuneSelf && !unspaced(runeAt(t.s, i-1)) {
			return none, false // "codec", "code2"
		}
		if password {
			// "password: x" and "password=x" are pairs, which have rules of their own.
			if tells && !(from == start && noun == "password" && isPairSeparator(t.s[from:i])) {
				if found, ok := t.passwordAt(i); ok {
					return found, true
				}
				if found, ok := t.codeAt(i); ok {
					return found, true
				}
			}
		} else if named == 0 {
			if found, ok := t.codeAt(i); ok {
				return found, sure || found.six
			}
		}
		if named > 0 {
			if end := t.contact(i); end >= 0 {
				i, kind = end, false
				continue
			}
		}
		end := i
		for wordRune(runeAt(t.low, end)) || named > 0 && runeAt(t.low, end) == '.' && wordRune(runeAt(t.low, end+1)) {
			if t.low[end] < utf8.RuneSelf && end > i && unspaced(t.low[end-1]) { // 是482913, 是Sommer2026
				break
			}
			if digitRune(t.low[end]) && named == 0 {
				return none, false
			}
			if end++; end-i > codeWordMax {
				return none, false
			}
		}
		if end == i {
			return none, false
		}
		word := string(t.low[i:end])
		i = end
		switch {
		case password && codeChanged[word]:
			changed = true
		case codeTells[word], word == "to" && (changed || polishNouns[noun]):
			tells, named = true, 0
		case kind && noCode[word]:
			return none, false
		case named > 0:
			if named--; named == 0 {
				return none, false
			}
			kind = kind && (word == "the" || codeKindOf[word])
		case codeKindOf[word]:
			of, kind = true, true
		case codeOf[word], word == "sent":
			sure, kind = true, false
		case codeFor[word]:
			named, kind = codeNamedMax, !sure
		case of && sure && !tells:
			named, kind = codeNamedMax-1, false
		case brand && sure && !tells && !noCode[word]:
			named = codeBrandMax
		default:
			return none, false
		}
	}
	return none, false
}

// contactRe is an address or a number that a code is for, which its pseudonym is too: "code for ada@quill.io is".
var contactRe = regexp.MustCompile(`^(?:[\w\x{c0}-\x{d6}\x{d8}-\x{f6}\x{f8}-\x{52f}\x{1e00}-\x{1eff}][\w.%+\x{c0}-\x{d6}\x{d8}-\x{f6}\x{f8}-\x{52f}\x{1e00}-\x{1eff}-]{0,63}@[\w.\x{c0}-\x{d6}\x{d8}-\x{f6}\x{f8}-\x{52f}\x{1e00}-\x{1eff}-]{0,254}[\w\x{c0}-\x{d6}\x{d8}-\x{f6}\x{f8}-\x{52f}\x{1e00}-\x{1eff}]|\+[0-9](?:[ .()-]{0,2}[0-9]){7,14}\b|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})`)

const contactMax = 64 + 1 + 255 + 1 // and what stands after it

// contact is where one that starts at i ends, or -1.
func (t *sentence) contact(i int) int {
	if runeAt(t.low, i) != '+' { // most words are followed by none of these
		end := i
		for c := runeAt(t.low, end); c >= 0 && (c < utf8.RuneSelf && wordRune(c) || isAddressLetter(c)) && end-i < 64; c = runeAt(t.low, end) {
			end++
		}
		if !strings.ContainsRune("@.%+-:", runeAt(t.low, end)) {
			return -1
		}
	}
	m := contactRe.FindString(string(t.low[i:min(i+contactMax, len(t.low))]))
	if m == "" {
		return -1
	}
	end := i + utf8.RuneCountInString(m)
	if next := runeAt(t.low, end); !strings.ContainsAny(m, "@+") && (next == ':' || next < utf8.RuneSelf && wordRune(next)) {
		return -1 // more than an IPv6 address
	}
	return end
}

// isPairSeparator reports whether s stands between the name and the value of a pair on one line.
func isPairSeparator(s []rune) bool {
	if len(s) > 0 && strings.ContainsRune("\"'`", s[0]) {
		s = s[1:]
	}
	if len(s) == 0 || s[0] != ':' && s[0] != '=' {
		return false
	}
	if s = s[1:]; len(s) > 0 && (s[0] == ':' || s[0] == '=') {
		s = s[1:]
	}
	return strings.Trim(string(s), " \t\"'`") == ""
}

// endBefore is where what stands before i ends: spaces, quotes, "*" and the ends of tags (</b>) are passed over.
func (t *sentence) endBefore(i int) int {
	for {
		for i > 0 && (codeSpace(t.s[i-1]) || strings.ContainsRune("\"'`*", t.s[i-1])) {
			i--
		}
		if runeAt(t.s, i-1) != '>' {
			return i
		}
		tag := i - 2
		for tag > 0 && i-tag < codeTagMax && t.s[tag] < utf8.RuneSelf && t.s[tag] != '<' && t.s[tag] != '>' {
			tag--
		}
		if next := runeAt(t.s, tag+1); runeAt(t.s, tag) != '<' || next != '/' && next != '!' { // React puts <!-- --> between a value and a text
			return i
		}
		i = tag
	}
}

// codeGives stand before a value that a text gives: "use 482913 as". After any other word a number is that of a thing:
// "Order 482913 is ready".
var codeGives = toSet("use enter type insert input code codes pin otp passcode password")

// isNumberOf reports whether a word stands right before the value at i that says what it is the number of.
func (t *sentence) isNumberOf(i int) bool {
	end := i
	for end > 0 && (t.low[end-1] == ' ' || t.low[end-1] == '\t') {
		end--
	}
	if end == i || !wordRune(runeAt(t.low, end-1)) {
		return false
	}
	from := end
	for wordRune(runeAt(t.low, from-1)) && end-from <= codeWordMax {
		from--
	}
	return !codeGives[string(t.low[from:end])]
}

// codeThe is what stands right after a word of codeTells when the value before that is a code, whatever stands before it: "Dear
// customer 482913 is the OTP".
var codeThe = toSet("the a an el la le il o")

// dash reports whether the value from from to to stands at the start of a line, and a dash or ":" between it and the noun at i
// on that line, in place of "is": "482913 - your code".
func (t *sentence) dash(from, to, i int) bool {
	start := from
	for start > 0 && from-start < 7 && strings.ContainsRune(" \t\"'`*", t.low[start-1]) {
		start--
	}
	if start > 0 && t.low[start-1] != '\n' {
		return false
	}
	for to < i && strings.ContainsRune(" \t\"'`*", t.low[to]) {
		to++
	}
	if to+1 >= i || !strings.ContainsRune("-–—:", t.low[to]) || t.low[to+1] != ' ' && t.low[to+1] != '\t' {
		return false
	}
	return !slices.Contains(t.low[to:i], '\n')
}

// kindAfter reports whether a word after the noun that ends at i, or after a word of codeKindOf there, says that it is a
// secret: "código de verificación".
func (t *sentence) kindAfter(i int) bool {
	for range 2 {
		for runeAt(t.low, i) == ' ' {
			i++
		}
		end := i
		for wordRune(runeAt(t.low, end)) && end-i <= codeWordMax {
			end++
		}
		word := string(t.low[i:end])
		if codeOf[word] {
			return true
		}
		if !codeKindOf[word] {
			return false
		}
		i = end
	}
	return false
}

// before is the value before the noun that starts at i: "482913 is your verification code".
func (t *sentence) before(i int, noun string, sure bool) (found told, ok bool) {
	n := 0
	after := noun
	t.wordsBefore(i, func(word string, from int) bool {
		number := t.digits(from) // 482913是您的验证码
		tells := codeTells[word] || word == "to" && polishNouns[noun] || tellsUnspaced(t.low[from]) || number > 0 && tellsUnspaced(runeAt(t.low, from+number))
		if tells || number > 0 && sure && !passwordNouns[noun] {
			e := t.endBefore(from + number)
			if e < from || number > 0 {
				if found, ok = t.codeBefore(e); ok {
					if tells {
						ok = (sure || found.six) && (sure && after == noun || codeThe[after] || codeOf[after] || !t.isNumberOf(found.from))
					} else {
						ok = t.dash(found.from, from+number, i)
					}
					return false
				}
			}
		}
		sure = sure || codeOf[word]
		n++
		after = word
		return n < codeBackMax && (!isDigit(word[0]) || len(word) == 1)
	})
	return found, ok
}

// findTold is every such value of s, left to right, in bytes, and the word for its marker. was is s before the pairs in it
// were redacted, as a code can be told by one: "OTP: 482913".
func findTold(s, was string) []replacement {
	told := toldIn(s)
	codes := map[string]bool{}
	addCodes(codes, s, told)
	if was != s {
		addCodes(codes, was, toldIn(was))
	}
	if len(codes) == 0 {
		return told
	}
	return withCopies(s, told, codes)
}

// codeRe is the form of a code, which a password can have too: "your one-time password is 482913".
var codeRe = regexp.MustCompile(`^(?:[0-9]{3}[ -]?[0-9]{3}|[0-9A-Z]{4,10}|[0-9A-Z]{3,5}-[0-9A-Z]{3,5})$`)

func addCodes(codes map[string]bool, s string, told []replacement) {
	for _, r := range told {
		if value := s[r.from:r.to]; codeRe.MatchString(value) {
			codes[strings.NewReplacer(" ", "", "-", "").Replace(value)] = true
		}
	}
}

// nbspRe is a space as HTML writes one that does not break.
var nbspRe = regexp.MustCompile(`(?i)&(?:nbsp|#160|#xa0);`)

func toldIn(s string) []replacement {
	if !canTell(s) {
		return nil
	}
	if strings.Contains(s, "&") {
		s = nbspRe.ReplaceAllStringFunc(s, func(space string) string { return strings.Repeat(" ", len(space)) })
	}
	t := sentence{s: []rune(s)}
	t.low = make([]rune, len(t.s))
	for i, c := range t.s {
		if c = plainLetter(c); capitalRune(c) {
			c += 'a' - 'A'
		}
		t.low[i] = c
	}
	var out []replacement
	last := 0
	offset, at := 0, 0 // the byte where character at starts
	byteOf := func(i int) int {
		for ; at < i; at++ {
			_, size := utf8.DecodeRuneInString(s[offset:])
			offset += size
		}
		return offset
	}
	for a := 0; a < len(t.low); a++ {
		noun := ""
		b := a
		for _, n := range codeNouns[t.low[a]] {
			if len(t.low)-a >= len(n) && string(t.low[a:a+len(n)]) == string(n) {
				noun, b = strings.ReplaceAll(string(n), " ", ""), a+len(n)
				break
			}
		}
		if noun == "" {
			continue
		}
		start := a
		a = b - 1
		if start < last || t.low[start] < 0x500 && wordRune(runeAt(t.low, start-1)) { // zipcode, _pin
			continue
		}
		sure := !anyCode[noun]
		if !sure {
			n, not := 0, false
			t.wordsBefore(start, func(word string, from int) bool {
				not = not || n == 0 && noCode[word]
				if codeOf[word] {
					next := n == 0 && strings.Trim(string(t.low[from+utf8.RuneCountInString(word):start]), " -") == ""
					sure = sure || !codeOfNext[word] || next
				} else if codeFailed[word] || isDigit(word[0]) { // "status 400, code 22102", "20% off code SAVE20"
					return false
				}
				n++
				return n < 4
			})
			if not {
				continue
			}
		}
		what := "code"
		if passwordNouns[noun] {
			what = "password"
		}
		add := func(found told, ok bool) {
			if ok && found.from >= last {
				from := byteOf(found.from)
				out = append(out, replacement{from, byteOf(found.to), what})
				last = found.to
			}
		}
		// Both sides, so that a text says the same once one of them is replaced. "2024 is the year of the password" tells none.
		add(t.before(start, noun, (sure || t.kindAfter(b)) && !passwordNouns[noun]))
		add(t.after(b, noun, sure))
	}
	return out
}

// isPart reports whether a digit next to these two characters, the nearer one first, is of an amount, a time, an id or
// a phone number: 482913.50, 3f2b8c1e-4829, 555 0132.
func isPart(near, far byte) bool {
	return strings.IndexByte(" .,:", near) >= 0 && isDigit(far) || near == '-' && isWordByte(far)
}

// withCopies is the values told, and what says one of the codes again: "@acme.io #482913", the last line of a text for a
// browser to read, or a link.
func withCopies(s string, told []replacement, codes map[string]bool) []replacement {
	var out []replacement
	k := 0
	for i := 0; i < len(s); i++ {
		a := i
		for i < len(s) && isWordByte(s[i]) {
			i++
		}
		if a == i {
			continue
		}
		for ; k < len(told) && told[k].to <= a; k++ {
			out = append(out, told[k])
		}
		if codes[s[a:i]] && !isPart(byteAt(s, a-1), byteAt(s, a-2)) && !isPart(byteAt(s, i), byteAt(s, i+1)) && !(k < len(told) && told[k].from < i) {
			out = append(out, replacement{a, i, "code"})
		}
	}
	return append(out, told[k:]...)
}
