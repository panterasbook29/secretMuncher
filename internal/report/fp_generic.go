package report

import (
	"encoding/base64"
	"encoding/json"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Generic family: the placeholder family (R12 a-f), Terraform dummy
// passwords (R17), non-credential key names (R18), GUID identifiers and
// data-dump identifiers (R19), the hex/GUID credential-key exemption (R20)
// with the "GUID or hash" demotion it guards, code identifiers (R21),
// publishable tokens and WebSocket handshake nonces (R22).

var (
	// genRePlaceholder is rePlaceholder plus "fake" at a word start, so
	// "makefake" or a random "...xfake..." run does not count.
	genRePlaceholder = rePlaceholder
	// genReBlob: a long run of base64/base64url/JWT characters, where the
	// placeholder words occur by chance.
	genReBlob     = regexp.MustCompile(`^[A-Za-z0-9+/=_.\-]+$`)
	genReAlnumSep = regexp.MustCompile(`[^A-Za-z0-9]+`)
	// genReSelfDesc: values that name themselves (SECRET_KEY_..., api_key_here).
	genReSelfDesc = regexp.MustCompile(`(?i)^(?:secret|api[_-]?key|token|private[_-]?key)[_-](?:key|token|value|here)(?:[_-]|$)`)
	genReSeqSub   = regexp.MustCompile(`(?i)0123456|123456789|abcdefgh|0011223344|1a2b3c4d|a1b2c3d4|abc123|xyz789`)

	// genReGK mirrors the key group of the gitleaks generic-api-key rule:
	// group 1 is the key name, group 2 the separator. \w and \s are spelled
	// out as Python's Unicode classes (the measured reference): with ASCII
	// \s a no-break space before "=" loses the key, and with it the
	// password-key gates.
	genReGK     = regexp.MustCompile(`(?i)([\p{L}\p{N}_.\- ]{0,50}?(?:access|auth|api|credential|creds|key|passw(?:or)?d|secret|token)[ \t\p{L}\p{N}_.\-]{0,20})[\t-\r\x1c-\x20\x85\p{Z}'"]{0,3}(=|>|:{1,3}=|\|\||:|=>|\?=|,)`)
	genReCamel1 = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	genReCamel2 = regexp.MustCompile(`([A-Z]+)([A-Z][a-z])`)

	// genReC1: a key name with a credential word (GUIDs under it are not identifiers).
	genReC1 = regexp.MustCompile(`(?i)passw|pwd|passphrase|secret|token|bearer|api[_\-. ]?key|apikey|auth[_\-. ]?key|private|license`)
	// genReCredKey: strong credential key names (hex/GUID values under them keep their score).
	genReCredKey = regexp.MustCompile(`(?i)(api[_\-. ]?(key|auth|token|secret)|apikey|access[_\-. ]?(key|token)|auth[_\-. ]?(key|token)|secret[_\-. ]?key|client[_\-. ]?secret|bearer|private[_\-. ]?token|^token$|^secret$)`)
	// genReDumpCred: key words that keep a data-dump value visible.
	genReDumpCred = regexp.MustCompile(`(?i)(secret|passw|pwd|auth|bearer|session|sess|cred|priv|api[_\- ]?key|apikey|access[_\- ]?key|client[_\- ]?key|signing|encrypt)`)

	// Code identifier shapes (R21).
	genReIdentA     = regexp.MustCompile(`^(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[a-z]{2,}(?:[A-Z0-9]{1,4}[a-z]{2,})+[0-9]*|(?:[A-Z]{1,4}[a-z]{2,}[0-9]*)+)$`)
	genReIdentB     = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[_.\-][a-z0-9]+)+$`)
	genReIdentC     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*(?:[_.\-][A-Za-z0-9]+)+$`)
	genReIdentSeg   = regexp.MustCompile(`^(?:[a-z]+[0-9]*|[A-Z]+[0-9]*|[a-z]+(?:[A-Z][a-z]+)+[0-9]*|(?:[A-Z][a-z]+)+[0-9]*)$`)
	genReIdentSplit = regexp.MustCompile(`[_.\-]`)
	genReLetters    = regexp.MustCompile(`[A-Za-z]+`)
	genReVowel      = regexp.MustCompile(`(?i)[aeiouy]`)
	genReCons5      = regexp.MustCompile(`(?i)[bcdfghjklmnpqrstvwxz]{5,}`)
	genReCons4      = regexp.MustCompile(`(?i)[bcdfghjklmnpqrstvwxz]{4,}`)
	genReDigitTail  = regexp.MustCompile(`[a-z]{2,}[0-9]{2,}$`)

	genRePublishable = regexp.MustCompile(`^pk\.eyJ|^pk_(test|live)_[0-9A-Za-z]{10,}$`)

	// Terraform dummy passwords (R17): dictionary words with at most a
	// 4-digit tail, or a short ascending digit run.
	genReTFDummy = regexp.MustCompile(`(?i)^(?:[a-z]+[_-])?(?:my[_-]?)?(?:pass(?:w[o0]rd)?|p@ss(?:w[o0]rd)?|secret|changeme|change[_-]me|qwerty|test(?:ing)?|admin|letmein|default|example|dummy|foo(?:bar)?|bar)(?:[_-]?(?:pass(?:word)?|secret|test))?[_-]?[0-9]{0,4}$|^(?:0?123456789?0?|1234|12345|123456|1234567|12345678)$`)
	// genReFixture: IsTestPath without docs/, demo/ and examples (deployed
	// demo environments hold real passwords).
	genReFixture = regexp.MustCompile(`(?i)(^|/)(__tests__|spec|specs|fixtures?|testdata|test-data|mocks?)(/|$)|(_test|\.test|\.spec|_spec)\.[a-z0-9]+$`)

	// JWT shape, for the "value followed by ..." elision check.
	genReJWT       = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*){0,3}`)
	genReJWTPrefix = regexp.MustCompile(`(?:^|[^A-Za-z0-9])(sk|pk|glc_)\.?$`)
	genReRSPS      = regexp.MustCompile(`^(RS|PS)[0-9]+$`)
)

var (
	// genConnRules: connection-string rules; connAdjs owns their placeholder checks.
	genConnRules = map[string]bool{"URI": true, "FTP": true, "Postgres": true, "MongoDB": true, "Redis": true,
		"JDBC": true, "LDAP": true, "RabbitMQ": true, "SMTP": true, "SFTP": true, "SQLServer": true}
	genPwTok = map[string]bool{"password": true, "passwd": true, "pwd": true, "pass": true, "passphrase": true, "passcode": true, "pw": true}
	// genNonCred: last key tokens that name something other than a credential.
	genNonCred    = genSet("id ids identifier uuid guid name names type types len length size count index idx mgmt suite map path file dir url uri endpoint prefix format version mode policy usage period parameter structure resource protocol available after last absent evidence description")
	genCredNoun   = genSet("token tokens secret secrets password passwd pwd pass passphrase key keys apikey credential credentials creds auth bearer authorization authentication")
	genIDTok      = genSet("id ids identifier")
	genAuthHolder = genSet("header headers value")
	genAuthNoun   = genSet("auth authorization authentication")
	genIDGuard    = genSet("secret session sess password passwd")
	genHashWords  = genSet("hash hashed digest sha sha1 sha256 sha512 md5 checksum fingerprint salt")
	genDumpExts   = genSet(".csv .tsv .log .jsonl .ndjson .evtx")
	genDumpIDTok  = genSet("id ids identifier uuid guid")
	genDumpIDPair = genSet("userkey keyname keyid keyidentifier")
	genSrcExts    = genSet(".c .h .cc .cpp .hpp .cs .java .py .go .js .ts .rb .php .s .rs .swift .kt .m .scala .groovy")
	// Data files beyond today's dataExts (R6 list), app packages and
	// office/database files, so R19's data-file arm matches the measured one.
	genDataExtra = genSet(".wasm .tar .bz2 .xz .zst .iso .img .dmg .dylib .o .a .lib .pyo .pdb .sys .jpeg .bmp .ico .woff2 .otf .eot .mp3 .mp4 .mov .avi .swf .dex")
	genAppPkg    = genSet(".apk .aab .ipa .whl .egg .nupkg .msi .deb .rpm .ear")
	genOfficeDB  = genSet(".doc .docx .xls .xlsx .xlsm .ppt .pptx .odt .ods .odp .db .sqlite .sqlite3 .mdb .kdbx .pcapng")
	// genJWTSigLen: valid signature lengths (base64url, no padding) per alg.
	genJWTSigLen = map[string][]int{"HS256": {43}, "HS384": {64}, "HS512": {86}, "ES256": {86}, "ES384": {128}, "ES512": {176}, "EdDSA": {86}}
)

// genJWTTail follows a JWT header on the line when the full token is there.
const genJWTTail = `[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`

func genSet(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

// genericAdjs: placeholder family, Terraform dummy passwords, non-credential
// key names, GUID identifiers, hash/GUID values, code identifiers,
// publishable tokens and WebSocket nonces.
func genericAdjs(s Signals, class string) []Adj {
	var out []Adj
	v := strings.TrimSpace(s.Secret)
	generic := class == ClassGeneric
	var name, sep string
	var kt []string
	if generic {
		name, sep = genKeyName(s.Match, v)
		kt = genTokens(name)
	}

	// R12: one placeholder signal (Rank keeps the most negative across families).
	if why := genPlaceholderReason(s, class, v, kt); why != "" {
		out = append(out, Adj{Points: -4, Reason: why, Placeholder: true})
	}

	if generic {
		out = append(out, genGenericRules(s, v, name, sep, kt)...)
	}

	// R17: Terraform dummy password literals.
	if s.Rule == "hashicorp-tf-password" && genTFDummy(v) {
		if genReFixture.MatchString(s.File) || s.Upstream == UpstreamProven {
			out = append(out, Adj{Reason: "dummy password in test fixture", Outcome: OutcomeNoise})
		} else {
			out = append(out, Adj{Points: -1, Reason: "dummy password literal"})
		}
	}
	return out
}

// genGenericRules: R19/R20 GUID and hash handling, R18, the data-dump
// identifier, R21 and R22, for generic rules only.
func genGenericRules(s Signals, v, name, sep string, kt []string) []Adj {
	var out []Adj
	noise := func(why string) { out = append(out, Adj{Reason: why, Outcome: OutcomeNoise}) }
	joined := strings.Join(kt, " ")
	isGUID := reGUID.MatchString(v)

	// R19 GUID identifier, R20 credential-key exemption, else the -5.
	if isGUID || reHexHash.MatchString(v) {
		exempt := (genReCredKey.MatchString(joined) || genReCredKey.MatchString(name)) && !genAny(kt, genHashWords)
		switch {
		case isGUID && (genNonCredKey(kt, sep) || (!genReC1.MatchString(joined) && (!genCredName(kt) || genIsDataFile(s, v)))):
			noise("GUID identifier")
		case !exempt:
			out = append(out, Adj{Points: -5, Reason: "GUID or hash"})
		default:
			out = append(out, Adj{Reason: "hex/GUID under credential key"})
		}
	}

	// R18 non-credential key name.
	if genNonCredKey(kt, sep) {
		noise("non-credential key name")
	}

	// R19 identifier in a structured log or export.
	if genDumpExts[genExt(s.File)] && len(kt) > 0 && !genReDumpCred.MatchString(joined) {
		last2 := kt
		if len(kt) > 2 {
			last2 = kt[len(kt)-2:]
		}
		if genDumpIDTok[kt[len(kt)-1]] || genDumpIDPair[strings.Join(last2, "")] || isGUID {
			noise("identifier in data dump")
		}
	}

	// R21 code identifier.
	if genCodeIdentifier(s, v, kt) {
		noise("code identifier")
	}

	// R22 publishable client tokens and WebSocket handshake nonces.
	if genRePublishable.MatchString(v) {
		noise("publishable client token")
	}
	if n := strings.ToLower(name); n == "sec-websocket-key" || n == "sec-websocket-accept" {
		noise("WebSocket handshake nonce")
	}
	return out
}

// genPlaceholderReason returns the placeholder-family reason for a location,
// or "". Connection-string and SQL Server rules are left to connAdjs.
func genPlaceholderReason(s Signals, class, v string, kt []string) string {
	if genConnRules[s.Rule] {
		return ""
	}
	why := ""
	if genPlaceholderValue(v) || genSeqToken(v) {
		why = "placeholder value"
	}
	if class == ClassGeneric && !genHasPwWord(kt) && why == "" {
		if (genReSelfDesc.MatchString(v) && utf8.RuneCountInString(v) <= 32) || genReSeqSub.MatchString(v) {
			why = "placeholder value"
		}
	}
	pem := s.Rule == "private-key" || s.Rule == "PrivateKey" || strings.Contains(v, "-----BEGIN")
	if !pem && (strings.Contains(v, "...") || strings.Contains(v, "…")) {
		why = "elided or truncated value"
	}
	if genVarLen(s.Rule) && s.Ctx != nil && s.Ctx.Line != "" && v != "" &&
		(strings.Contains(s.Ctx.Line, v+"...") || strings.Contains(s.Ctx.Line, v+"…")) && !genJWTWhole(v, s.Ctx.Line) {
		why = "elided or truncated value"
	}
	return why
}

// genPlaceholderValue is IsPlaceholder with "fake" at a word start, never
// applied to PEM material or long encoded blobs (random hits).
func genPlaceholderValue(v string) bool {
	if strings.Contains(v, "-----BEGIN") {
		return false
	}
	if len(v) > 200 && genReBlob.MatchString(v) {
		return false
	}
	return genRePlaceholder.MatchString(v)
}

// genIsPlaceholder reports the R12 placeholder signal for a location (for
// rules elsewhere that depend on it, e.g. template paths).
func genIsPlaceholder(s Signals, class string) bool {
	v := strings.TrimSpace(s.Secret)
	var kt []string
	if class == ClassGeneric {
		name, _ := genKeyName(s.Match, v)
		kt = genTokens(name)
	}
	return genPlaceholderReason(s, class, v, kt) != ""
}

// genSeqToken reports a token of at least 12 alphanumerics, with at least 4
// digits stepping +1 or -1 throughout and at least 4 letters stepping the
// same way with at most one break (a1b2c3d4e5f6, 9f8a7b6c5d4e).
func genSeqToken(v string) bool {
	for _, t := range genReAlnumSep.Split(v, -1) {
		if len(t) < 12 {
			continue
		}
		var ds, ls []int
		for _, c := range strings.ToLower(t) {
			switch {
			case c >= '0' && c <= '9':
				ds = append(ds, int(c-'0'))
			case c >= 'a' && c <= 'z':
				ls = append(ls, int(c))
			}
		}
		if len(ds) < 4 || len(ls) < 4 || !genMonotone(ds, 0) {
			continue
		}
		if genMonotone(ls, 1) {
			return true
		}
	}
	return false
}

// genMonotone reports a sequence stepping +1 or -1 with at most maxBreaks exceptions.
func genMonotone(xs []int, maxBreaks int) bool {
	for _, step := range []int{1, -1} {
		breaks := 0
		for i := 1; i < len(xs); i++ {
			if xs[i]-xs[i-1] != step {
				breaks++
			}
		}
		if breaks <= maxBreaks {
			return true
		}
	}
	return false
}

// genVarLen: rules whose captures have no fixed length, so a "..." right
// after the value on the line means the value was cut.
func genVarLen(rule string) bool {
	switch rule {
	case "jwt", "JWT", "URI", "GoogleOauth2":
		return true
	}
	return genericRule(rule) || strings.HasPrefix(rule, "curl-auth")
}

// genJWTWhole reports a value that is a whole JWT (decodable header with alg,
// JSON payload, signature of a plausible length), or a header-only fragment
// whose full token is on the line: a "..." after it is prose, not elision.
func genJWTWhole(v, line string) bool {
	v = strings.NewReplacer(`\_`, "_", `\-`, "-").Replace(v)
	loc := genReJWT.FindStringIndex(v)
	if loc == nil || genReJWTPrefix.MatchString(v[:loc[0]]) {
		return false
	}
	tok := v[loc[0]:loc[1]]
	segs := strings.Split(tok, ".")
	h := genB64JSON(segs[0])
	if h == nil {
		return false
	}
	if _, ok := h["alg"]; !ok {
		return false
	}
	var payload map[string]any
	if len(segs) > 1 && segs[1] != "" {
		payload = genB64JSON(segs[1])
	}
	sig := ""
	if len(segs) > 2 {
		sig = segs[2]
	}
	if payload == nil || sig == "" {
		// Header only: whole when the line holds a longer 3-segment token.
		// One linear search (rescanning the rest of the line from every
		// occurrence of the header is quadratic).
		head := strings.TrimRight(tok, ".")
		if !strings.Contains(line, head) {
			return false
		}
		return regexp.MustCompile(regexp.QuoteMeta(head) + genJWTTail).MatchString(line)
	}
	alg, _ := h["alg"].(string)
	allowed := genJWTSigLen[alg]
	if allowed == nil && genReRSPS.MatchString(alg) {
		allowed = []int{171, 342, 512, 683}
	}
	if allowed == nil {
		return true
	}
	n := len(strings.TrimRight(sig, "="))
	for _, a := range allowed {
		if a == n {
			return true
		}
	}
	return false
}

// genB64JSON decodes a base64url JSON object, nil if it is not one.
func genB64JSON(seg string) map[string]any {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(seg, "="))
	if err != nil || !utf8.Valid(b) {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}

// GenericKeyName returns the key a gitleaks generic match assigns the value
// to ("" when unknown), e.g. "UniqueTokenIdentifier" for
// `"UniqueTokenIdentifier":"<value>"`.
func GenericKeyName(match, value string) string {
	name, _ := genKeyName(match, strings.TrimSpace(value))
	return name
}

// genKeyName returns the key name and its separator: the last generic-rule
// key capture in the match text before the value.
func genKeyName(match, v string) (string, string) {
	if match == "" || v == "" {
		return "", ""
	}
	i := strings.Index(match, v)
	if i < 0 {
		i = strings.Index(match, genFirstRunes(v, 12))
	}
	if i <= 0 {
		return "", ""
	}
	ms := genReGK.FindAllStringSubmatchIndex(match[:i], -1)
	if len(ms) == 0 {
		return "", ""
	}
	m := ms[len(ms)-1]
	return strings.TrimSpace(match[m[2]:m[3]]), match[m[4]:m[5]]
}

func genFirstRunes(s string, n int) string {
	i := 0
	for j := range s {
		if i == n {
			return s[:j]
		}
		i++
	}
	return s
}

// genTokens splits a key name into lowercase words (camelCase, snake, spaces).
func genTokens(name string) []string {
	s := genReCamel1.ReplaceAllString(name, "${1} ${2}")
	s = genReCamel2.ReplaceAllString(s, "${1} ${2}")
	var out []string
	for _, t := range genReAlnumSep.Split(s, -1) {
		if t != "" {
			out = append(out, strings.ToLower(t))
		}
	}
	return out
}

func genAny(kt []string, set map[string]bool) bool {
	for _, t := range kt {
		if set[t] {
			return true
		}
	}
	return false
}

// genNonCredKey (R18): the key names an identifier, type, size, path...
// A comma separator is a positional argument, not a label, and
// secret_id/session_id stay credentials.
func genNonCredKey(kt []string, sep string) bool {
	if len(kt) == 0 || sep == "," {
		return false
	}
	last := kt[len(kt)-1]
	if !genNonCred[last] {
		return false
	}
	return !(genIDTok[last] && len(kt) > 1 && genIDGuard[kt[len(kt)-2]])
}

// genCredName: the key ends in a credential noun (an unknown key counts).
func genCredName(kt []string) bool {
	if len(kt) == 0 {
		return true
	}
	last := kt[len(kt)-1]
	if genCredNoun[last] {
		return true
	}
	if len(kt) > 1 && genAuthHolder[last] && genAuthNoun[kt[len(kt)-2]] {
		return true // AUTHORIZATION_HEADER, authHeader, auth_value
	}
	return genIDTok[last] && len(kt) > 1 && genIDGuard[kt[len(kt)-2]]
}

// genIsDataFile: IsDataFile plus the binary, app-package and media types of
// the R6 data-file list (office and database files are not data dumps). A
// dot file such as "logs/.log" has no extension (genExt), as measured.
func genIsDataFile(s Signals, v string) bool {
	x := genExt(s.File)
	if (IsDataFile(s.File) && (x != "" || strings.HasSuffix(strings.ToLower(s.File), ".min.js"))) || genDataExtra[x] {
		return true
	}
	if genAppPkg[x] && !reStrongValue.MatchString(v) {
		return true
	}
	return s.Ctx != nil && s.Ctx.Kind == "binary" && !genOfficeDB[x]
}

// genPwWord: a key token that names a password, including compound
// lower-case keys (adminpassword, rootpwd, dbpass) that camelCase and snake
// splitting cannot separate.
func genPwWord(t string) bool {
	if genPwTok[t] {
		return true
	}
	for _, w := range []string{"passw", "pwd", "passphrase", "passcode"} {
		if strings.Contains(t, w) {
			return true
		}
	}
	return len(t) > 4 && (strings.HasSuffix(t, "pass") || strings.HasSuffix(t, "pw"))
}

// genHasPwWord: any key token names a password.
func genHasPwWord(kt []string) bool {
	for _, t := range kt {
		if genPwWord(t) {
			return true
		}
	}
	return false
}

// genCodeIdentifier (R21): the value is a symbol name, not a secret. Never
// under a password, secret or credential key (compound tokens included).
func genCodeIdentifier(s Signals, v string, kt []string) bool {
	for _, t := range kt {
		if genPwWord(t) || strings.Contains(t, "secret") || strings.Contains(t, "cred") {
			return false
		}
	}
	if genReDigitTail.MatchString(v) || !genIdentShape(v) {
		return false
	}
	if genPronounceable(v) {
		return true
	}
	i := strings.Index(s.Match, v)
	return genSrcExts[genExt(s.File)] && i > 0 && !strings.ContainsRune("\"'`", rune(s.Match[i-1]))
}

// genExt is Python's posixpath.splitext extension, lower-cased (the
// reference): leading dots of the base name do not start an extension, so
// ".log" or "dir/.csv" have none.
func genExt(file string) string {
	base := strings.TrimLeft(path.Base(strings.ToLower(file)), ".")
	if strings.HasSuffix(file, "/") {
		return ""
	}
	return path.Ext(base)
}

// genIdentShape: UPPER_SNAKE, camelCase, PascalCase (wordy), lower
// snake/kebab/dotted (wordy, at most 30% digits), or segmented identifiers.
func genIdentShape(v string) bool {
	if v == "" {
		return false
	}
	wordy := genWordy(v)
	if genReIdentA.MatchString(v) && wordy {
		return true
	}
	if genReIdentB.MatchString(v) && wordy {
		digits := 0
		for _, c := range v {
			if c >= '0' && c <= '9' {
				digits++
			}
		}
		if float64(digits)/float64(utf8.RuneCountInString(v)) <= 0.3 {
			return true
		}
	}
	if genReIdentC.MatchString(v) {
		segs := genReIdentSplit.Split(v, -1)
		if len(segs) < 2 {
			return false
		}
		for _, sg := range segs {
			if len(sg) > 16 || !genReIdentSeg.MatchString(sg) {
				return false
			}
		}
		return wordy || strings.Contains(v, "_")
	}
	return false
}

// genWordy: every letter run of 4+ has a vowel and no 5 consonants in a row.
func genWordy(v string) bool {
	for _, run := range genReLetters.FindAllString(v, -1) {
		if len(run) >= 4 && !genReVowel.MatchString(run) {
			return false
		}
		if genReCons5.MatchString(run) {
			return false
		}
	}
	return true
}

// genWordParts splits an identifier into words ([A-Z]?[a-z]+), acronyms
// (an upper-case run not followed by a lower-case letter) and digit runs;
// other characters are skipped.
func genWordParts(v string) []string {
	isLower := func(c byte) bool { return c >= 'a' && c <= 'z' }
	isUpper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	var parts []string
	n := len(v)
	for i := 0; i < n; {
		c := v[i]
		j := i + 1
		switch {
		case isLower(c), isUpper(c) && j < n && isLower(v[j]):
			for j < n && isLower(v[j]) {
				j++
			}
		case isUpper(c):
			for j < n && isUpper(v[j]) {
				j++
			}
			if j < n && isLower(v[j]) {
				j-- // the last capital starts the next word
			}
		case isDigit(c):
			for j < n && isDigit(v[j]) {
				j++
			}
		default:
			i++
			continue
		}
		parts = append(parts, v[i:j])
		i = j
	}
	return parts
}

// genPronounceable: mostly words of 3+ letters with enough vowels.
func genPronounceable(v string) bool {
	parts := genWordParts(v)
	bare := genReIdentSplit.ReplaceAllString(v, "")
	if strings.Join(parts, "") != bare {
		return false
	}
	var digits, alpha []string
	for _, p := range parts {
		if p[0] >= '0' && p[0] <= '9' {
			digits = append(digits, p)
		} else {
			alpha = append(alpha, p)
		}
	}
	if len(digits) > max(1, len(parts)/3) {
		return false
	}
	letters, long := 0, 0
	for _, p := range alpha {
		letters += len(p)
		if len(p) >= 3 {
			long++
		}
	}
	if float64(letters) < 0.6*float64(len(bare)) || long < 2 {
		return false
	}
	for _, p := range alpha {
		if len(p) < 3 {
			continue
		}
		vowels := 0
		for _, c := range strings.ToLower(p) {
			if strings.ContainsRune("aeiouy", c) {
				vowels++
			}
		}
		if float64(vowels)/float64(len(p)) < 0.25 || genReCons4.MatchString(p) {
			return false
		}
	}
	return true
}

// genTFDummy (R17): a dictionary or sequence password, or one repeated
// character, after trimming the quotes gitleaks keeps.
func genTFDummy(v string) bool {
	tv := strings.Trim(v, "\"'`")
	if genReTFDummy.MatchString(tv) {
		return true
	}
	if utf8.RuneCountInString(tv) < 4 {
		return false
	}
	first, _ := utf8.DecodeRuneInString(tv)
	for _, c := range tv {
		if c != first {
			return false
		}
	}
	return true
}
