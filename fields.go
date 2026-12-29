package fidiba

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// What a field's name says about its value (algorithms.md 8.1): a secret, personal data, or neither.

// secretNames are a secret as they are, once normalised.
var secretNames = toSet(`
	password passwd pwd pass passphrase secret token accesstoken refreshtoken idtoken apikey apisecret clientsecret privatekey
	authorization auth cookie setcookie session sessionid csrftoken xcsrftoken xxsrftoken xapikey xauthtoken proxyauthorization
	otp pin cvv cvc securitycode credential credentials connectionstring databaseurl dsn passwordhash passworddigest
	bearer csrf xsrf mnemonic secrets csc ccv cvd cvvnum mpin samlresponse psw pswd pw pwhash rpkey secretid
	oobcode bindingcode fastlykey honeycombteam appwritekey msclientprincipal forwardedauthorization originalauthorization oauthverifier paymentmethodnonce
	clave mdp`)

// secretQueryNames are names of URL query and form parameters that are secrets too: API keys in URLs, signed URLs, OAuth
// codes.
var secretQueryNames = toSet("key sig code xamzcredential")

// secretSuffixes: names that end with one of these are a secret too. The first that fits names the marker in text.
var secretSuffixes = strings.Fields(`
	password passphrase secret token apikey accesskey secretkey privatekey credentials signature
	passwd passcode passcodes passwordhash passworddigest tokenhash tokenvalue
	dbpass userpass loginpass adminpass rootpass smtppass mailpass emailpass ftppass proxypass redispass
	onetimecode verificationcode confirmationcode securitycode accesscode authcode authenticationcode authorizationcode activationcode devicecode codeverifier
	recoverycode recoverycodes backupcode backupcodes resetcode smscode logincode verifycode twofactorcode 2facode mfacode
	pincode pinnumber pinhash
	apikeys privatekeys encryptionkey decryptionkey signingkey sshkey masterkey licensekey hmackey sharedkey authkey sessionkey
	cryptokey pgpkey gpgkey rsakey webhookkey deploykey functionskey subscriptionkey applicationkey encryptioncustomerkey ssecustomerkey
	transactionkey cardcode verificationvalue
	seedphrase recoveryphrase secretphrase securityanswer secretanswer phpsessid jsessionid connectsid
	newpass oldpass currentpass confirmpass passhash resetkey activationkey recoverykey accountkey mnemonicphrase
	contrasena contrasenya motdepasse passwort kennwort wachtwoord losenord passord adgangskode kodeord salasana katasandi matkhau slaptazodis
	clavesecreta clavedeacceso claveacceso claveprivada codigodeverificacion codigoverificacion codigodeseguridad codigoseguridad codigodeverificacao
	codigoverificacao codigodeseguranca codigoseguranca codedeverification codedesecurite sicherheitscode bestatigungscode verifizierungscode
	пароль парола κωδικος κωδικός 密码 密碼 口令 验证码 驗證碼 パスワード 暗証番号 認証コード 비밀번호 암호 인증번호 كلمةالمرور كلمةالسر رمزعبور סיסמה סיסמא पासवर्ड รหัสผ่าน`)

// foreignWords are the words for a password in other languages, in plain letters. In text they are weak: what follows them
// can be a sentence.
var foreignWords = toSet(`
	contrasena contrasenya contrasenas senha senhas passwort kennwort mdp wachtwoord losenord passord adgangskode
	kodeord salasana jelszo haslo heslo lozinka parola sifre sandi nenosiri nywila`)

// secretWords: a name with one of these words is a secret, unless its last word says it is about the secret.
var secretWords = toSet(`password passwords passwd pwd passphrase passcode otp otps totp hotp cvv cvc cvn csc ccv mpin psw pswd hmac jwt jwts
	secret secrets credential credentials csrf xsrf ` + strings.Join(slices.Collect(maps.Keys(foreignWords)), " "))

// aboutSecrets are words of what is known about a secret: password_updated_at, otp_length, secret_name, jwt_issuer.
var aboutSecrets = toSet(`
	at on in by is as count counts total type types kind method methods policy policies length len min max minlength maxlength size
	ttl expiry expires expiration expired date time timestamp status state enabled disabled required optional set unset valid invalid
	verified strength score attempts tries retries remaining left limit name names id ids uuid arn ref version label title
	description desc fields provider issuer audience alg algorithm algo format rule rules error errors message messages msg
	prompt placeholder seconds minutes hours days changed change updated update created modified used age manager regex pattern
	column table path file filename dir present exists needed supported visible visibility period interval window channel mode
	sent resent flag region scope scopes kid index protected source category level chiave less param parameter header only
	checks result results response matches scan scanning rotation settings setting config configuration options option
	reset resets test tests spec exception exceptions middleware handler service controller validator hasher encoder form view page
	ts tsx js jsx mjs cjs py go rb php java kt cs rs cpp swift scala vue svelte mts cts ex exs erl erb ejs dart lua clj hs fs vb groovy
	cshtml phtml twig liquid hbs jsp haml stdin`)

// aboutCardCodes say so of a card's code only, wherever they follow it: cvc_check is "pass", but password_check is the
// password again.
var (
	aboutCardCodes = toSet("check match result results response")
	cardCodes      = toSet("cvv cvc cvn csc ccv")
)

// repeatedNames are last words of a field that has the same in it as another one, or as good as: pin_confirmation holds
// the PIN again.
var repeatedNames = toSet("confirmation confirm again repeat verify normalized normalised kana kanji")

// secretPrefixes start a word that goes on: passwordconfirmation.
var secretPrefixes = strings.Fields("password passwd passphrase passcode")

// weakSecrets are words of prose too: in text they need more than a colon after them (8.2).
var weakSecrets = toSet("token tokens secret secrets session sessionid auth authorization pass cookie pin bearer credential credentials signature csrf xsrf clave " +
	"motdepasse katasandi matkhau slaptazodis " + strings.Join(slices.Collect(maps.Keys(foreignWords)), " ") + " " +
	strings.Join(slices.DeleteFunc(slices.Clone(secretSuffixes), isASCII), " "))

// codeNames are secrets only when the value looks like one.
var codeNames = toSet("code mfa 2fa twofactor emailcode phonecode confirmcode codigo")

// notCodes: beside one of these a code is what an answer or a record is called: {"code": "1042", "message": "no such order"}.
// Beside seldomCodes too, but not a code of six digits: {"type": "totp", "code": "482913"}.
var (
	notCodes    = toSet("message msg error errors detail details reason hint name title description label data result mensaje mensagem erro errore erreur detalle detalhe motivo razon nombre nome nom titulo titre descripcion descricao descrizione resultado")
	seldomCodes = toSet("status type estado tipo stato statut")
)

// namingKeys are the names of an object's field that says what another one holds: {"name": "password", "value":
// "hunter2"}. namedKeys are that other's.
var (
	namingKeys = strings.Fields(`
		name key field param parameter header attribute property variable id propertyname fieldname settingname optionname metakey type
		system`)
	namedKeys = toSet(`
		value values val newvalue oldvalue stringvalue defaultvalue rejectedvalue invalidvalue attemptedvalue originalvalue
		fieldvalue settingvalue optionvalue metavalue`)
)

// piiNames are the names of personal data, once normalised, each with its kind. piiEndings also count at the end of a
// longer name: customer_email, billing_phone_number.
var piiNames, piiEndings = func() (map[string]string, map[string]string) {
	names, endings := map[string]string{}, map[string]string{}
	add := func(kind, exact, ends string) {
		for _, n := range strings.Fields(exact) {
			names[n] = kind
		}
		for _, n := range strings.Fields(ends) {
			names[n], endings[n] = kind, kind
		}
	}
	add("email", "", "email emails emailaddress emailaddresses mail "+
		"correo correoelectronico courriel mejl почта 邮箱 电子邮件 電子メール メールアドレス 이메일")
	add("phone", "waid", "phone phones phonenumber phonenumbers phoneno mobile mobilenumber mobileno mobilephone tel telephone "+
		"telephonenumber cellphone cellnumber msisdn whatsapp whatsappnumber cell fax faxnumber contactnumber "+`
		telefono telefone telefon telefoon telefonnummer telefoonnummer numerodetelefono numerodetelefone numerotelefono numerodetelephone celular movil cellulare handynummer mobilnummer numertelefonu
		rufnummer nomorhp nomortelepon simu телефон 电话 電話 电话号码 手机 手机号 手机号码 電話番号 携帯番号 전화번호 휴대폰번호 الهاتف טלפון`)
	add("card", "pan", "cardnumber cardno ccnumber creditcard creditcardnumber debitcardnumber "+
		"numerotarjeta numerodetarjeta numerodecartao numerocartao numerodecarte kartennummer kreditkartennummer kortnummer 银行卡号 カード番号 카드번호")
	add("ssn", "nin tin idnumber identification identificationnumber", `
		ssn ssnlast socialsecurity socialsecuritynumber nationalid nationalidnumber nationalinsurancenumber taxid taxidnumber taxnumber taxpayerid
		vatnumber passport passportnumber passportno driverlicense driverslicense drivinglicense driverlicence driverslicence drivinglicence
		driverlicensenumber driverslicensenumber drivinglicensenumber driverlicencenumber driverslicencenumber drivinglicencenumber
		accountnumber accountno bankaccount bankaccountnumber routingnumber sortcode medicalrecordnumber imei imsi
		nino ninumber nhsnumber aadhaar aadhar aadhaarnumber vatid taxids mrn cpf cpfcnpj
		dni nif cpr cprnummer fodselsnummer cuit cuil curp cedula numerodocumento numerodedocumento documentodeidentidad pasaporte passaporte passeport numerodepasseport reisepass
		reisepassnummer personalausweis personalausweisnummer steuernummer steuerid codicefiscale personnummer pesel bsn паспорт инн снилс 身份证 身份证号
		身份证号码 护照号 マイナンバー 주민등록번호 여권번호`)
	add("ip", "ip ipaddress remoteaddr remoteaddress clientip", "")
	add("date", "bday", `
		dob dateofbirth birthdate birthday
		fechadenacimiento fechanacimiento datadenascimento datanascimento datedenaissance datenaissance
		geburtsdatum geburtstag geboortedatum datadinascita datanascita dataurodzenia fodelsedatum fodselsdato dogumtarihi tanggallahir
		датарождения 出生日期 生日 生年月日 생년월일`)
	add("coordinate", "long coordinates", "lat lng lon latitude longitude latlng latlong latlon iplatitude iplongitude citylatlong")
	add("iban", "", "iban ibannumber")
	add("text", `
		name names address addresses line1 line2 addr1 addr2 zip fromzip tozip callerzip calledzip cardholder accountholder cardname ccname
		namefirst namelast displaynamelastfirst unstructuredname adminarea2 vpa mac udid idfa gaid
		nombre nombres nom noms nome nomes naam namn navn nama jina имя direccion endereco adresse adress adres indirizzo alamat anwani адрес 名字 名前 住所 地址 住址 주소 이름`, `
		firstname lastname fname lname fullname givenname familyname surname middlename maidenname nameoncard creditcardname nickname username
		usernames streetaddress
		addressline addressline1 addressline2 addressline3 formattedaddress street town city ipcity postcode postalcode zipcode salary diagnosis religion ethnicity
		deviceid macaddress advertisingid
		apellido apellidos primerapellido segundoapellido nombrecompleto sobrenome nomecompleto prenom prenoms nomdefamille nomcomplet vorname nachname familienname
		cognome voornaam achternaam fornamn efternamn fornavn etternavn efternavn nazwisko imie jmeno prijmeni soyad soyadi adsoyad vezeteknev keresztnev prenume
		namalengkap hoten фамилия отчество фио 姓名 氏名 성명 calle rua strasse strase straat ciudad cidade ville wohnort stad woonplaats codigopostal codepostal postleitzahl plz город улица`)
	return names, endings
}()

// doubtful are names that are words of their own too, so the value must fit them, as it must a name that only ends like
// one.
var doubtful = toSet("mail cell fax correo mejl почта")

// endingMax is the longest of piiEndings: a longer end of a name is none of them.
var endingMax = func() (n int) {
	for ending := range piiEndings {
		n = max(n, len(ending))
	}
	return n
}()

// parts are the names that say more inside a field that is personal data, as {"name": {"first": "Ada"}} and name[first]
// have them.
var parts = map[string]map[string]bool{
	// Also as DynamoDB ({"S": "Ada"}), Firestore ({"doubleValue": 51.5}) and database/sql ({"Float64": 51.5}) write them.
	"any":     toSet("value number string stringvalue formattedvalue doublevalue integervalue s n float64 int64 int32"),
	"name":    toSet("first last middle given family full maiden second formatted text"),
	"phone":   toSet("nationalnumber digits raw data"),
	"date":    toSet("day month year time timestampvalue"),
	"address": toSet("formatted full text line locality"),
}

// piiJoined are endings that no other word has, so they also count inside one: useremail, contactphonenumber.
var piiJoined = [][2]string{
	{"email", "email"}, {"emailaddress", "email"}, {"phonenumber", "phone"}, {"mobilenumber", "phone"}, {"firstname", "text"},
	{"lastname", "text"}, {"fullname", "text"}, {"surname", "text"}, {"dateofbirth", "date"}, {"cardnumber", "card"},
}

// persons: "..._name" is a person's after one of these, also with an "s" (a table's: users_name): customer_name, not
// file_name.
var persons = toSet(`
	customer client cardholder holder recipient contact patient guest member employee student owner author sender receiver beneficiary
	payer payee buyer seller passenger traveller traveler doctor spouse husband wife father mother guardian billing shipping
	delivery legal real preferred person applicant candidate creator signer display visitor attendee subscriber reviewer caller profile user people
	address`)

// places: "..._address" and "..._zip" are a person's after one of these, also with an "s": home_address, not
// server_address.
var places = toSet(`
	home work office billing shipping delivery mailing postal street residential residence permanent full customer client user contact
	recipient sender patient employee member owner holder person people guest pickup dropoff address`)

// people are names that hold a person's name as often as something else, by how many words the value then has at least:
// {"author": "Ada Quill"}, but not {"author": 7} or {"last": "2026-12-27"}. Each is the whole name of a field.
var people = func() map[string]int {
	names := map[string]int{"first": 1, "last": 1}
	for n := range toSet(`
		customer client author assignee reporter owner recipient sender contact patient employee manager creator attendee guest
		passenger tenant`) {
		names[n] = 2
	}
	return names
}()

// linkWords are words of the address of a link that lets whoever has it in, before its token (8.2 "Links"). linkFor and
// linkEnds are in the name of a field with such a link: invite_url, magicLink, reset_password_uri.
var (
	linkWords = toSet(`
		reset resets recover recovery verify verification verifyemail confirm confirmation confirmations activate activation invite invites invitation
		invitations magic magiclink unsubscribe password passwords passwordless token tokens login signin logon join accept share shared otp
  signup register registration validate validation verifications authenticate unlock
  resetpassword passwordreset forgotpassword confirmemail verifyaccount activateaccount confirmaccount acceptinvite acceptinvitation`)
	linkFor = strings.Fields(`
		reset recover verif confirm activat invit magic unsubscri login signin signup register unlock accept join share password`)
	linkEnds = strings.Fields("url urls link links uri href")
)

// field is what a name says.
type field struct {
	norm    string // the normalised name (8.1), which customers' keep and column: names are compared with
	secret  string // the word that makes it a secret: text gets it as the marker, never what stands around it
	weak    bool   // a secret whose name is an ordinary word too
	byValue string // "code" or "tokens": a secret only when isSecretField says so
	kind    string // the kind of personal data
	// ending: the kind holds only for a value that can be of it. The name merely ends like one, or is a word of its own too.
	ending bool
	words  int  // one of people: how many words a person's name has in it
	link   bool // its value is a link that lets whoever has it in
}

// nameMax: a longer name, which only a sender makes up, is read as its last characters. Looking a name up must stay cheap.
const nameMax = 1024

// The cache is bounded: names come from untrusted input (JSON keys, query names), so it is reset when full.
var (
	fieldMu    sync.RWMutex
	fieldCache = map[string]field{}
)

// leftInName is what a redactor left in a name, which says nothing about its value.
var leftInName = regexp.MustCompile(`\[(?:secret|pii|redacted):[^\]\[]*\]`)

func fieldOf(name string) field {
	name = lastCharacters(name, nameMax)
	fieldMu.RLock()
	f, ok := fieldCache[name]
	fieldMu.RUnlock()
	if ok {
		return f
	}
	name = strings.Clone(name) // a piece of a body would keep all of the body in memory
	own := name
	if strings.Contains(name, "[") {
		own = leftInName.ReplaceAllString(name, "")
	}
	segments := segmentsOf(own)
	f = classify(segments[0])
	if outer := segments[1:]; f.secret == "" && (f.kind == "" || f.words > 0) && len(outer) > 0 {
		// password[first] is a password still, as token[value] is a token, and name[first] a part of a name.
		if !aboutSecrets[f.norm] {
			for _, o := range outer {
				if around := classify(o); around.secret != "" && around.byValue == "" && (!around.weak || parts["any"][f.norm]) {
					f.secret, f.kind, f.words = around.secret, "", 0
					break
				}
			}
		}
		if f.secret == "" {
			if part := classify(outer[0]).partKind(f.norm); part != "" || f.words == 0 {
				f.kind, f.words = part, 0
			}
		}
	}
	fieldMu.Lock()
	if len(fieldCache) > 10000 {
		fieldCache = map[string]field{}
	}
	fieldCache[name] = f
	fieldMu.Unlock()
	return f
}

func lastCharacters(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := len(s)
	for ; n > 0 && i > 0; n-- {
		_, size := utf8.DecodeLastRuneInString(s[:i])
		i -= size
	}
	return s[i:]
}

// railsPart is how Rails names the parts of a date: birth_date(1i) is the year, (2i) the month, (3i) the day.
var railsPart = regexp.MustCompile(`\([1-6][if]\)$`)

// classify is what one segment of a name says by itself.
func classify(name string) field {
	name = withoutAccents(name)
	rails := byte(0)
	if m := railsPart.FindString(name); m != "" {
		rails, name = m[1], name[:len(name)-len(m)]
	}
	if len(name) > len("__c") { // how Salesforce ends the name of a field that a customer added: SSN__c
		name = strings.TrimSuffix(name, "__c")
	}
	f := field{norm: normSeparators.Replace(asciiLower(name))}
	var words []string
	if !strings.Contains(name, "=") { // "password=hunter2" is a text, and says what it holds itself
		words = wordsOf(name)
	}
	if n := len(words); n > 1 && repeatedNames[words[n-1]] {
		words = words[:n-1]
	}
	names := []string{f.norm}
	if joined := strings.Join(words, ""); joined != "" && joined != f.norm {
		names = append(names, joined)
	}
	if f.classifySecret(names, words); f.secret == "" {
		f.classifyPersonal(names, words)
		if f.kind == "" {
			if f.words = people[f.norm]; f.words > 0 {
				f.kind = "text"
			} else {
				f.link = slices.ContainsFunc(linkEnds, func(end string) bool { return strings.HasSuffix(f.norm, end) }) &&
					(slices.ContainsFunc(linkFor, func(word string) bool { return strings.Contains(f.norm, word) }) ||
						// The word itself, but no "accessor".
						strings.Contains(strings.ReplaceAll(f.norm, "accessor", " "), "access"))
			}
		}
	}
	if rails != 0 && f.kind == "date" {
		switch {
		case rails > '3': // the time comes after the day
			f.kind = ""
		case rails == '2':
			f.kind = "month"
		}
	}
	return f
}

// partKind is the kind of a field inside f, when f is personal data: {"name": {"first": "Ada"}}, {"phone": {"number":
// "..."}}.
func (f field) partKind(norm string) string {
	within := ""
	switch {
	case f.words > 0:
		return ""
	case f.kind == "" || parts["any"][norm]:
		return f.kind
	case f.kind == "date" && norm == "month":
		return norm
	case f.kind == "date", f.kind == "phone":
		within = f.kind
	case f.kind == "text" && (strings.HasSuffix(f.norm, "name") || strings.HasSuffix(f.norm, "names")):
		within = "name"
	case f.kind == "text" && (strings.HasSuffix(f.norm, "address") || strings.HasSuffix(f.norm, "addresses")):
		within = "address"
	}
	if parts[within][norm] {
		return f.kind
	}
	return ""
}

// byteOrderMark can stand before the first name of a body.
const byteOrderMark = "\ufeff"

var normSeparators = strings.NewReplacer("-", "", "_", "", ".", "", " ", "", byteOrderMark, "")

func normName(name string) string { return fieldOf(name).norm }

// lastWord is the last word of a name.
func lastWord(name string) string {
	if words := wordsOf(name); len(words) > 0 {
		return words[len(words)-1]
	}
	return ""
}

// numberedForm is how Django and others number the forms on a page: form-0-name, contacts.0.name.
var numberedForm = regexp.MustCompile(`(?s)^(.*)[-.][0-9]+[-.]([A-Za-z].*)$`)

// segmentsOf is what a name is made of, the innermost first: user[password] is named password, in user. An index is no
// name: password[], user[password][0].
func segmentsOf(name string) []string {
	var out []string
	end := len(name)
	for end > 0 && name[end-1] == ']' {
		open := strings.LastIndexByte(name[:end], '[')
		if open < 0 || strings.Contains(name[open+1:end-1], "]") {
			break
		}
		if inner := name[open+1 : end-1]; strings.Trim(inner, "0123456789") != "" {
			out = append(out, inner)
		}
		end = open
	}
	if end == 0 && len(out) > 0 {
		return out
	}
	rest := cmp.Or(name[:end], name)
	if m := numberedForm.FindStringSubmatch(rest); m != nil {
		return append(out, m[2], m[1])
	}
	return append(out, rest)
}

func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }
func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// wordsOf is the words of a name, lower-cased, without the digits that end them: user_password2 and userPassword2 are
// [user, password]. An "x" in front (X-OTP) says nothing. Characters outside ASCII are letters.
func wordsOf(name string) []string {
	var out []string
	from := 0
	end := func(to int) {
		if w := strings.TrimRight(name[from:to], "0123456789"); w != "" {
			out = append(out, asciiLower(w))
		}
		from = to
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if strings.HasPrefix(name[i:], byteOrderMark) {
			end(i)
			from = i + len(byteOrderMark)
			i = from - 1
		} else if c < utf8.RuneSelf && !isUpper(c) && !isLower(c) && !isDigit(c) {
			end(i)
			from = i + 1
		} else if isUpper(c) && i > from {
			before := name[i-1]
			plural := byteAt(name, i+1) == 's' && !isLower(byteAt(name, i+2)) // OTPs
			if isLower(before) || isDigit(before) || isUpper(before) && isLower(byteAt(name, i+1)) && !plural {
				end(i)
			}
		}
	}
	end(len(name))
	if len(out) > 1 && out[0] == "x" {
		out = out[1:]
	}
	return out
}

func (f *field) classifySecret(names, words []string) {
	last := ""
	if len(words) > 0 {
		last = words[len(words)-1]
	}
	f.secret = secretWordOf(names)
	if f.secret == "" && last == "pin" {
		f.secret = last
	}
	if f.secret == "" && !aboutSecrets[last] {
		for i, w := range words {
			if secretWords[w] {
				if !cardCodes[w] || !slices.ContainsFunc(words[i+1:], func(w string) bool { return aboutCardCodes[w] }) {
					f.secret = w
				}
			} else {
				for _, p := range secretPrefixes {
					if rest, ok := strings.CutPrefix(w, p); ok && rest != "" && !aboutSecrets[rest] {
						f.secret = p
						break
					}
				}
			}
			if f.secret != "" {
				break
			}
		}
	}
	if f.secret == "" {
		if i := slices.IndexFunc(names, func(n string) bool { return codeNames[n] }); i >= 0 {
			f.secret, f.byValue = names[i], "code"
		} else if slices.ContainsFunc(names, func(n string) bool { return strings.HasSuffix(n, "tokens") }) {
			f.secret, f.byValue = "tokens", "tokens"
		}
	}
	f.weak = weakSecrets[f.secret]
}

// secretWordOf is the secret name or suffix that one of the normalised names has, or "".
func secretWordOf(names []string) string {
	for _, n := range names {
		if secretNames[n] {
			return n
		}
	}
	for _, s := range secretSuffixes {
		for _, n := range names {
			if strings.HasSuffix(n, s) {
				return s
			}
		}
	}
	return ""
}

func (f *field) classifyPersonal(names, words []string) {
	for _, n := range names {
		if f.kind = piiNames[n]; f.kind != "" {
			f.ending = doubtful[n]
			return
		}
	}
	// The longest ending counts. No further back than one can start: a sender chooses the name, and how many words it has.
	ending := ""
	for i := len(words) - 1; i > 0 && len(ending)+len(words[i]) <= endingMax; i-- {
		ending = words[i] + ending
		if kind := piiEndings[ending]; kind != "" {
			f.kind, f.ending = kind, true
		}
	}
	if f.kind != "" {
		return
	}
	// Written as one word too: customername, homeaddress.
	joined := names[len(names)-1]
	before := func(end string) string {
		if n := len(words); n > 1 && words[n-1] == end {
			return words[n-2]
		}
		if owner, ok := strings.CutSuffix(joined, end); ok {
			return owner
		}
		return ""
	}
	is := func(words map[string]bool, w string) bool { return words[w] || words[strings.TrimSuffix(w, "s")] }
	if is(persons, before("name")) || is(persons, before("names")) || is(places, before("address")) || is(places, before("zip")) {
		f.kind = "text"
		return
	}
	for _, j := range piiJoined {
		if strings.HasSuffix(joined, j[0]) {
			f.kind, f.ending = j[1], true
		}
	}
	if m := birthPart.FindStringSubmatch(joined); f.kind == "" && m != nil {
		f.kind = cmp.Or(m[1], "date")
	}
}

// birthPart is a part of a date of birth in a field of its own. The month is a kind of its own, since any other two
// digits can be a day.
var birthPart = regexp.MustCompile(`(?:dob|birth|birthday|birthdate|dateofbirth)(?:day|(month)|year)$`)

// saysNothing reports whether a name is neither a secret's nor personal data's, whatever the value is.
func saysNothing(name string) bool {
	f := fieldOf(name)
	return f.secret == "" && f.kind == ""
}

// isLinkWord reports whether a part of an address says that the link lets whoever has it in.
func isLinkWord(segment string) bool {
	if strings.Contains(segment, "[") {
		segment = leftInName.ReplaceAllString(segment, "")
	}
	if utf8.RuneCountInString(segment) > 64 {
		return false
	}
	before := ""
	for _, w := range wordsOf(segment) {
		if linkWords[w] || linkWords[before+w] { // sign-in, logOn
			return true
		}
		before = w
	}
	return false
}

// isSecretName reports whether the name alone makes its value a secret.
func isSecretName(name string) bool {
	f := fieldOf(name)
	return f.secret != "" && f.byValue == ""
}

// oneTimeCode is what the digits of a one-time code look like, and codeInTwo how people read one out: "482 913".
var (
	oneTimeCode = regexp.MustCompile(`^[0-9]{4,8}$`)
	codeInTwo   = regexp.MustCompile(`^([0-9]{3,4})[ -]([0-9]{3,4})$`)
)

// besides is what stands beside a field, in an object or a row with these names (8.1): looked through once, and only when
// it matters.
type besides struct {
	names                         []string
	looked, never, seldom, valued bool
}

func (b *besides) look() {
	if b.looked {
		return
	}
	b.looked = true
	for _, n := range b.names {
		norm := normName(n)
		b.never, b.seldom, b.valued = b.never || notCodes[norm], b.seldom || seldomCodes[norm], b.valued || namedKeys[norm]
	}
}

// explain reports whether another field here says that a "code", of six digits or not, is no one-time code.
func (b *besides) explain(sixDigits bool) bool {
	if b == nil {
		return false
	}
	b.look()
	return b.never || b.seldom && !sixDigits
}

// holdsValue reports whether a field here holds the value of what another one names.
func (b *besides) holdsValue() bool {
	if b == nil {
		return false
	}
	b.look()
	return b.valued
}

// isCode reports whether a value looks like a one-time code: 482913, "482 913", or a long random one. Of the numbers only
// those of six digits do.
func isCode(v any, beside *besides) bool {
	text, isText := v.(string)
	if n, ok := numberOf(v); ok {
		text = canonicalNumber(n)
	} else if !isText {
		return false
	}
	digits := text
	if m := codeInTwo.FindStringSubmatch(text); m != nil {
		digits = m[1] + m[2]
	}
	number := oneTimeCode.MatchString(digits)
	six := number && len(digits) == 6
	if !six && (!isText || !number && !(unguessable(text) && unguessable(withoutPersonal(text)))) {
		return false
	}
	return !beside.explain(six)
}

// duration is when a rate limit's tokens are back: "6m0s".
var duration = regexp.MustCompile(`^(?:[0-9.]+(?:ms|[hms]))+$`)

// isCountedToken reports whether a value under "tokens" is one.
func isCountedToken(v any) bool {
	s, ok := v.(string)
	return ok && utf8.RuneCountInString(s) >= 8 && strings.Trim(s, "0123456789.,") != "" && !duration.MatchString(s)
}

// isSecretField reports whether a field is a secret (8.1): a "code" by its value and what stands beside it, "tokens"
// unless they count, and a card's code unless it is one letter, which is what a bank answers to one: {"cvv_code": "M"}.
func isSecretField(name string, value any, beside *besides) bool {
	f := fieldOf(name)
	if f.byValue == "" {
		s, _ := value.(string)
		isAnswer := cardCodes[f.secret] && len(s) == 1 && (isUpper(s[0]) || isLower(s[0]))
		return f.secret != "" && !isAnswer
	}
	is := isCountedToken
	if f.byValue == "code" {
		is = func(v any) bool { return isCode(v, beside) }
	}
	if a, ok := value.([]any); ok {
		return len(a) > 0 && !slices.ContainsFunc(a, func(v any) bool { return !is(v) })
	}
	return is(value)
}

var sevenDigits = regexp.MustCompile(`[0-9]{7}`)

// degrees is a number of degrees with a fraction, or two of them as a text: "51.5074, -0.1278".
var degrees = regexp.MustCompile(`^(?:[+-]?[0-9]{1,3}\.[0-9]+|[\[(]?[+-]?[0-9]{1,3}\.[0-9]+[ ,;]{1,3}[+-]?[0-9]{1,3}\.[0-9]+[\])]?)$`)

// isDegrees reports whether a value is of degrees, as a number, a text or a database's decimal.
func isDegrees(v any) bool {
	if o, ok := v.(*Object); ok {
		v, _ = o.Vals["$dec"].(string)
	}
	if n, ok := numberOf(v); ok {
		return degrees.MatchString(string(n))
	}
	s, ok := v.(string)
	return ok && degrees.MatchString(s)
}

// hasDegrees reports whether a value, a list of them, of points as GeoJSON has them, or an object around one ({"value":
// 51.5}) holds degrees.
func hasDegrees(v any) bool {
	if a, ok := v.([]any); ok {
		return slices.ContainsFunc(a, hasDegrees)
	}
	if isDegrees(v) {
		return true
	}
	o, ok := v.(*Object)
	return ok && slices.ContainsFunc(o.Keys, func(k string) bool { return parts["any"][normName(k)] && isDegrees(o.Vals[k]) })
}

var (
	// A UUID as some databases give it: without its hyphens, or its 16 bytes.
	bareUUID  = regexp.MustCompile(`(?i)^[0-9a-f]{12}[1-8][0-9a-f]{3}[89ab][0-9a-f]{15}$`)
	uuidBytes = regexp.MustCompile(`^[A-Za-z0-9+/]{22}(?:==)?$`)
	// rowIDName is a name that is a row's id in many apps, where other rows go on pointing to it: a device's, and a tax's,
	// whose number as a tax number has more than six digits.
	rowIDName = regexp.MustCompile(`(?:(deviceid)|taxids?|vatid)[0-9]*$`)
	idNumber  = regexp.MustCompile(`^-?[0-9]+$`)
)

// isRowID reports whether the value of a field is a row's id in the app's database: a number or a UUID.
func isRowID(f field, v any) bool {
	m := rowIDName.FindStringSubmatchIndex(f.norm)
	if m == nil {
		return false
	}
	if o, ok := v.(*Object); ok {
		if b, ok := o.Vals["$b64"].(string); ok {
			return uuidBytes.MatchString(b)
		}
		v = o.Vals["$bigint"]
	}
	s, _ := v.(string)
	if n, ok := numberOf(v); ok {
		s = canonicalNumber(n)
	}
	if idNumber.MatchString(s) {
		return m[2] >= 0 || len(s) <= 6
	}
	return uuidRe.MatchString(s) || bareUUID.MatchString(s)
}

// digitsText is a number's digits, also those of a database's: {"$dec": "0.05"}.
func digitsText(v any) (string, bool) {
	if n, ok := numberOf(v); ok {
		return canonicalNumber(n), true
	}
	if o, ok := v.(*Object); ok {
		text, ok := cmp.Or(o.Vals["$dec"], o.Vals["$bigint"]).(string)
		return text, ok
	}
	return "", false
}

// fits reports whether a value can be of the kind that field f has: {"mobile": 3} counts, and {"tax_id": 57} is a row's id.
func fits(kind string, value any, f *field) bool {
	if f != nil && isRowID(*f, value) {
		return false
	}
	if kind == "coordinate" {
		s, ok := value.(string)
		return !ok || strings.Trim(s, "-+0123456789.,;()[] ") == ""
	}
	if kind != "email" && kind != "phone" {
		return true
	}
	digits, ok := digitsText(value)
	return !ok || kind == "phone" && sevenDigits.MatchString(digits)
}

// choice is what a box to tick or a list to choose from sends, which is no address and no number to call:
// notifications[email]=1.
var choice = regexp.MustCompile(`^(?:true|false|on|off|yes|no|[0-9]{1,4})$`)

// piiKindOf is the kind of personal data a field holds, by its name and, where names mislead, by what the value can be.
func piiKindOf(name string, value any) string {
	f := fieldOf(name)
	if f.kind == "coordinate" { // {"short": ..., "long": ...} are texts, and a whole degree is no address
		if hasDegrees(value) {
			return f.kind
		}
		return ""
	}
	if f.kind == "" || !fits(f.kind, value, &f) {
		return ""
	}
	s, ok := value.(string)
	if f.words > 0 {
		if ok && isPersonsName(s, f.words) {
			return f.kind
		}
		return ""
	}
	if !ok {
		return f.kind
	}
	if (f.kind == "email" || f.kind == "phone") && choice.MatchString(asciiLower(s)) {
		return ""
	}
	if !f.ending {
		return f.kind
	}
	switch f.kind {
	case "email":
		if !strings.Contains(s, "@") {
			return ""
		}
	case "phone":
		if len(digitsOf(s)) < 5 && isASCII(s) {
			return ""
		}
	}
	return f.kind
}

func isASCII(s string) bool {
	return strings.IndexFunc(s, func(c rune) bool { return c >= utf8.RuneSelf }) < 0
}

// unguessable reports whether v is long and varied enough to be a random token (8.8, 8.9), not a word, a number or a
// date.
func unguessable(v string) bool {
	return len(v) >= 16 && len(v) <= 4096 && strings.IndexFunc(v, notVisible) < 0 && varied(v)
}

func notVisible(c rune) bool { return c < 0x21 || c > 0x7e }

// varied reports whether v has a digit, a letter and ten different characters.
func varied(v string) bool {
	var seen []rune
	digit, letter := false, false
	for _, c := range v {
		if len(seen) < 10 && !slices.Contains(seen, c) {
			seen = append(seen, c)
		}
		digit = digit || c >= '0' && c <= '9'
		letter = letter || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
	}
	return len(seen) == 10 && digit && letter
}
