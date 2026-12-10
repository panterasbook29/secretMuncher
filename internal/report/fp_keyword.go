package report

import (
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/panterasbook29/secretMuncher/internal/names"
)

// Keyword-detector family (R1-R7, R27): TruffleHog detectors that only find a
// keyword near a bare character class (kwDetectors, thdetectors.go) match
// hashes, UUIDs, URL path segments, slices of encoded blobs and integrity
// hashes that happen to sit near a common word.

// DetectorClass classifies a rule: generic (gitleaks generic-*), keyword
// (a TruffleHog keyword near a bare character class) or specific (a format
// with a fixed prefix or structure).
func DetectorClass(rule, scanner, value string) string {
	if genericRule(rule) {
		return ClassGeneric
	}
	if scanner != "trufflehog" {
		return ClassSpecific
	}
	if _, ok := kwDetectors[rule]; !ok {
		return ClassSpecific
	}
	v := strings.TrimSpace(value)
	if reStrongValue.MatchString(v) {
		return ClassSpecific
	}
	switch rule {
	case "Gitlab":
		// Gitlab v2/v3 tokens carry a gl*- prefix; only v1 is a keyword match.
		if kwReGitlabPrefix.MatchString(v) {
			return ClassSpecific
		}
	case "CloudflareApiToken":
		// v2 tokens are cfut_/cfat_; only v1 is a keyword match.
		if strings.HasPrefix(v, "cfut_") || strings.HasPrefix(v, "cfat_") {
			return ClassSpecific
		}
	}
	return ClassKeyword
}

// kwReGitlabPrefix matches GitLab's prefixed token formats.
var kwReGitlabPrefix = regexp.MustCompile(`^gl(?:pat|dt|ft|cbt|rt|rtr|ptt|soat|imt|agent|oas|ffct)-`)

// keywordAssigned reports a keyword-detector value assigned to its keyword:
// found by both scanners, or on the JSON-unescaped context line
// (a) KW... = VALUE, (b) a KW host URL with ?key=VALUE, (c) KW...("VALUE"),
// (d) KW ... auth|login|--key VALUE, (e) a credential-named key = VALUE with
// KW on the line or in the 3 previous lines, or a <value>/value: line with KW
// in the previous lines.
func keywordAssigned(s Signals) bool {
	if s.Scanners > 1 {
		return true
	}
	if s.Ctx == nil || s.Ctx.Line == "" {
		return false
	}
	re := kwRegexps(s.Rule)
	v := strings.TrimSpace(s.Secret)
	if re == nil || v == "" {
		return false
	}
	prev := strings.Join(s.Ctx.Prev, "\n")
	// The JSON-unescaped line first; the raw line too, so unescaping can only
	// add evidence (a value whose own text holds an escape, a non-JSON line).
	raw := s.Ctx.Line
	if un := kwUnescaper.Replace(raw); un != raw && kwAssignedOn(re, un, prev, v) {
		return true
	}
	return kwAssignedOn(re, raw, prev, v)
}

// kwAssignedOn applies keywordAssigned's forms (a)-(e) to one line: each form
// must end exactly at an occurrence of v, and v must not continue.
func kwAssignedOn(re *kwRes, line, prev, v string) bool {
	for _, i := range kwIndexAll(line, v) {
		// The forms reach a few dozen bytes back; kwWin bounds the work on
		// huge lines (stored lines hold 240 bytes before the value).
		before, after := line[max(0, i-kwWin):i], line[i+len(v):]
		switch {
		case re.assign.MatchString(before) && kwBoundary(after, "+/="),
			re.url.MatchString(before) && kwBoundary(after, ""),
			re.call.MatchString(before) && after != "" && strings.ContainsRune("\"'`", rune(after[0])),
			re.cli.MatchString(before) && kwBoundary(after, ""),
			kwReCredAssign.MatchString(before) && kwBoundary(after, "+/=") && re.kw.MatchString(prev+"\n"+line),
			kwValueLine(line[:i]) && re.kw.MatchString(prev):
			return true
		}
	}
	return false
}

// kwValueLine: the text before the value is `<value>` or `value:`/`value=`
// (optionally quoted) after leading whitespace only.
func kwValueLine(before string) bool {
	rest := strings.TrimLeft(before, "\t\n\f\r ")
	return len(rest) <= kwWin && kwReValueLine.MatchString(rest)
}

// keywordAdjs: hash/UUID values, identifier fields, URL path segments, blob
// slices, compiled binaries, lockfile integrity, no-digit values.
func keywordAdjs(s Signals, class string) []Adj {
	if class != ClassKeyword && class != ClassGeneric {
		return nil
	}
	v := strings.TrimSpace(s.Secret)
	if v == "" {
		return nil
	}
	var out []Adj
	noise := func(reason string) { out = append(out, Adj{Reason: reason, Outcome: OutcomeNoise}) }
	if class == ClassGeneric {
		// R3 is the only rule of this family for generic rules.
		if kwIdentifierField(s, v) {
			noise("identifier field")
		}
		return out
	}
	ext := kwExt(s.File)
	assigned := keywordAssigned(s)
	binary := s.Ctx != nil && s.Ctx.Kind == "binary"
	// R2: hash or UUID values. A mixed-case vendor format never comes out as
	// single-case hex of its own length; elsewhere a hash/UUID is noise in
	// archives, binaries, id fields and lockfile integrity tokens, else -3.
	// The first noise reason is the location's: R2's vendor-format reason,
	// then R3's identifier field, then R2's archive/id-field reason.
	lens, mixed := kwMixed[s.Rule]
	mixed = mixed && kwHasInt(lens, len(v)) && kwSingleCaseHex(v) && !assigned
	if mixed {
		noise("hash/UUID, not this key format")
	}
	// R3: the value sits in a uuid/id/hash field.
	if kwIdentifierField(s, v) {
		noise("identifier field")
	}
	if !mixed && (kwReHash.MatchString(v) || reGUID.MatchString(v)) && !assigned && s.Scanners <= 1 {
		if binary || kwArchiveExts[ext] || kwIdentifierField(s, v) || kwLockIntegrity(s, v) {
			noise("GUID or hash in archive/id field")
		} else {
			out = append(out, Adj{Points: -3, Reason: "GUID or hash value"})
		}
	}
	// R4: a path segment of a URL whose host has nothing to do with the vendor.
	if kwURLPathSegment(s, v) {
		noise("path segment of an unrelated URL")
	}
	// R5: a slice of a long base64 run that is not a key container.
	if kwBlobSlice(s, v) {
		noise("slice of embedded encoded blob")
	}
	// R6(b): keyword hits in compiled or media binaries.
	if kwCompiledBinary(s, ext, binary) {
		noise("keyword match in compiled/media binary")
	}
	// R7: a lockfile integrity hash.
	if kwLockIntegrity(s, v) {
		noise("lockfile integrity hash")
	}
	// R27: letters only, from a detector whose token always allows digits.
	if kwReLetters.MatchString(v) && kwTokensHaveDigits(s.Rule) {
		out = append(out, Adj{Points: -3, Reason: "no digits"})
	}
	return out
}

var (
	// kwReHash: hex digests (MD5, SHA-1, SHA-256, SHA-512), optional 0x.
	kwReHash    = regexp.MustCompile(`(?i)^(0x)?([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$`)
	kwReLetters = regexp.MustCompile(`^[A-Za-z]+$`)

	// kwMixed: hand-verified vendors whose real keys are mixed-case
	// alphanumeric, with the detector's token length(s). Hex-native and
	// lowercase vendors (IpStack, Shortcut, Privacy, Audd, Honeycomb's hex
	// form) and Pepipost (unverified alphabet) are deliberately absent.
	kwMixed = map[string][]int{
		"Box": {32}, "ShodanKey": {32}, "Miro": {27}, "TLy": {60}, "Aiven": {372},
		"Eraser": {20}, "CloudflareApiToken": {40}, "Gitlab": {20, 21, 22},
	}

	// kwIDKeys: key names (whole, lowercased) that hold identifiers or digests.
	kwIDKeys = kwSet("uuid", "guid", "id", "ids", "hash", "md5", "sha", "sha1", "sha256", "sha384", "sha512",
		"checksum", "digest", "integrity", "etag", "fingerprint", "thumbprint", "nonce", "h1")

	// kwArchiveExts: archives, packages and binaries TruffleHog unpacks or scans raw.
	kwArchiveExts = kwSet(".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".zst", ".7z", ".rar", ".jar", ".war", ".ear",
		".apk", ".aab", ".ipa", ".dex", ".whl", ".egg", ".nupkg", ".msi", ".deb", ".rpm", ".dmg", ".iso", ".img",
		".exe", ".dll", ".so", ".dylib", ".sys", ".o", ".a", ".lib", ".pdb", ".bin", ".wasm", ".pyc", ".class", ".evtx")
	// kwCompiledExts: compiled code, images and fonts.
	kwCompiledExts = kwSet(".wasm", ".exe", ".dll", ".so", ".dylib", ".o", ".a", ".lib", ".dex", ".pyc", ".pyo",
		".class", ".bin", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot")
	// kwOfficeDBExts: binary containers that regularly hold real credentials.
	kwOfficeDBExts = kwSet(".doc", ".docx", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".odt", ".ods", ".odp",
		".db", ".sqlite", ".sqlite3", ".mdb", ".kdbx", ".pcapng")
	// kwEncodedExts and kwBinaryMagic: base64 files that decode to an
	// executable, image, PDF or wasm module (MZ, ELF, PNG, JPEG, GIF, PDF, wasm).
	kwEncodedExts = kwSet(".b64", ".base64", ".hex")
	kwBinaryMagic = []string{"TVqQ", "TVpQ", "f0VMR", "iVBOR", "/9j/", "R0lGOD", "JVBER", "AGFzbQ"}
	// kwKeyBlobHeads: base64 runs that may themselves be keys or tokens
	// (DER, base64 PEM, JKS, JCEKS, JSON/JWT).
	kwKeyBlobHeads = []string{"MII", "LS0tLS1CRUdJT", "/u3+7", "zs7Ozg", "eyJ"}

	kwLockfiles = kwSet("go.sum", "go.work.sum", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
		"pnpm-lock.yaml", "Cargo.lock", "composer.lock", "Gemfile.lock", "Podfile.lock", "packages.lock.json",
		"uv.lock", "pdm.lock", "flake.lock", "mix.lock", "pubspec.lock", "Package.resolved", ".terraform.lock.hcl",
		"poetry.lock", "Pipfile.lock")
	// kwReIntegrity: integrity tokens in lockfiles.
	kwReIntegrity = regexp.MustCompile(`h1:[A-Za-z0-9+/]{43}=|sha(?:1|256|384|512)-[A-Za-z0-9+/]+=*|(?:sha256|sha512|zh):[0-9a-fA-F]{40,128}|--hash=sha256:[0-9a-f]{64}|"integrity"\s*:\s*"[^"]+"|checksum\s*=\s*"[0-9a-f]{64}"`)

	// keywordAssigned, detector-independent forms, matched against the text
	// before the value: a credential-named key, and a <value>/value: line.
	kwReCredAssign = regexp.MustCompile("(?i)(?:key|token|secret|api|auth|access|passw(?:or)?d|pwd|credential)[\\w\\-]*[\"'`]?\\s*(?:=|:|=>|:=|>)\\s*[\"'`]?$")
	kwReValueLine  = regexp.MustCompile("^(?:<value>|[\"']?value[\"']?\\s*[:=])\\s*[\"'`]?$")

	// R4, matched against the text before an occurrence of the value: an
	// http(s) URL whose path ends right before it (group 1: the host), and a
	// credential query parameter. kwURLSegmentEnd: what may follow the value
	// (`[/.?#"'\s]` or the end of the line).
	kwReURLBefore   = regexp.MustCompile(`https?://([^/\s"'<>()]+)[^\s"'<>()]*/$`)
	kwReCredParam   = regexp.MustCompile(`[?&][\w-]*(?i:key|token|secret|auth)[\w-]*=$`)
	kwURLSegmentEnd = "/.?#\"'\t\n\f\r "

	// kwUnescaper undoes JSON/string escaping on a context line.
	kwUnescaper = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\'`, `'`, `\/`, `/`, `\n`, " ", `\r`, " ", `\t`, " ")
)

// kwWin bounds the text searched around a value on a context line, and
// kwMaxOcc the occurrences of the value looked at.
const (
	kwWin    = 1024
	kwMaxOcc = 64
)

// kwRes holds a detector's keyword regexps, compiled once.
type kwRes struct {
	kw, label              *regexp.Regexp // keyword anywhere; a whole host label
	assign, url, call, cli *regexp.Regexp // keywordAssigned (a)-(d), anchored at the value
}

var kwCache sync.Map // rule -> *kwRes

// kwRegexps returns the compiled keyword regexps of a detector, nil if it is
// not a keyword detector.
func kwRegexps(rule string) *kwRes {
	if r, ok := kwCache.Load(rule); ok {
		return r.(*kwRes)
	}
	d, ok := kwDetectors[rule]
	if !ok || len(d.Keywords) == 0 {
		return nil
	}
	r, err := kwCompile(strings.Join(d.Keywords, "|"))
	if err != nil {
		// The keywords are RE2 fragments; fall back to literals if one does
		// not compile with Go's regexp.
		q := make([]string, len(d.Keywords))
		for i, k := range d.Keywords {
			q[i] = regexp.QuoteMeta(k)
		}
		if r, err = kwCompile(strings.Join(q, "|")); err != nil {
			return nil
		}
	}
	got, _ := kwCache.LoadOrStore(rule, r)
	return got.(*kwRes)
}

func kwCompile(alt string) (*kwRes, error) {
	kw := "(?:" + alt + ")"
	q := "[\"'`]"
	srcs := []string{
		`(?i)` + kw,
		`(?i)^` + kw + `$`,
		`(?i)(?:^|[^a-z])` + kw + `[\w.\- ]{0,20}?` + q + `?\s*(?:=|:|=>|:=|>)\s*` + q + `?$`,
		`(?i)` + kw + `[\w.\-]*\.[a-z]{2,}(?::\d+)?/\S*?[?&][\w\-]*(?:key|token|secret|auth)[\w\-]*=$`,
		`(?i)` + kw + `[\w.]*\(\s*(?:\w+\s*=\s*)?` + q + `$`,
		`(?i)` + kw + `[\w.\- ]{0,30}?\s+(?:auth|login|--?[\w-]*(?:key|token|secret|auth))(?:\s+|=)["']?$`,
	}
	res := make([]*regexp.Regexp, len(srcs))
	for i, src := range srcs {
		re, err := regexp.Compile(src)
		if err != nil {
			return nil, err
		}
		res[i] = re
	}
	return &kwRes{kw: res[0], label: res[1], assign: res[2], url: res[3], call: res[4], cli: res[5]}, nil
}

// kwIdentifierField (R3): the value occurs literally, is a hex digest or a
// GUID, and every key in front of it is an identifier/digest name.
func kwIdentifierField(s Signals, v string) bool {
	c := s.Ctx
	if c == nil || !c.Literal || len(c.Keys) == 0 {
		return false
	}
	if !kwReHash.MatchString(v) && !reGUID.MatchString(v) {
		return false
	}
	for _, k := range c.Keys {
		if !kwIDKeys[strings.ToLower(k)] {
			return false
		}
	}
	return true
}

// kwURLPathSegment (R4): the value is a path segment of an http(s) URL, not a
// credential query parameter, and the host is not the vendor's: no keyword in
// its eTLD+1, no host label equal to a keyword, and every keyword occurrence
// in the 50 chars before the value lies inside the host.
func kwURLPathSegment(s Signals, v string) bool {
	if s.Ctx == nil || !strings.Contains(s.Ctx.Line, "://") {
		return false
	}
	line := s.Ctx.Line
	occ := kwIndexAll(line, v)
	if len(occ) == 0 {
		return false
	}
	re := kwRegexps(s.Rule)
	if re == nil {
		return false
	}
	// A credential query parameter anywhere on the line: not a path segment.
	for _, j := range occ {
		if kwReCredParam.MatchString(line[max(0, j-kwWin):j]) {
			return false
		}
	}
	for _, j := range occ {
		if after := line[j+len(v):]; after != "" && !strings.ContainsRune(kwURLSegmentEnd, rune(after[0])) {
			continue
		}
		lo := max(0, j-kwWin)
		m := kwReURLBefore.FindStringSubmatchIndex(line[lo:j])
		if m == nil {
			continue
		}
		hs, he := lo+m[2], lo+m[3]
		host := line[hs:he]
		if i := strings.LastIndex(host, "@"); i >= 0 {
			host = host[i+1:]
		}
		if i := strings.Index(host, ":"); i >= 0 {
			host = host[:i]
		}
		host = strings.ToLower(host)
		if re.kw.MatchString(names.Registrable(host)) {
			return false
		}
		for _, label := range strings.Split(host, ".") {
			if re.label.MatchString(label) {
				return false
			}
		}
		ws := max(0, j-50)
		inside := true
		for _, k := range re.kw.FindAllStringIndex(line[ws:j], -1) {
			if a := ws + k[0]; a < hs || a >= he {
				inside = false
				break
			}
		}
		if inside {
			return true
		}
	}
	return false
}

// kwBlobSlice (R5): the value is a small slice of a long base64 run that does
// not start like a key container. A value that is its whole line is a list
// item (one key per line), not a slice: RunLen may join lines, the measured
// rule did not.
func kwBlobSlice(s Signals, v string) bool {
	c := s.Ctx
	if c == nil || !c.Literal || c.RunLen <= 0 || strings.TrimSpace(c.Line) == v {
		return false
	}
	if c.RunLen < max(1000, len(v)+64) || float64(len(v))/float64(c.RunLen) >= 0.5 {
		return false
	}
	for _, h := range kwKeyBlobHeads {
		if strings.HasPrefix(c.RunHead, h) {
			return false
		}
	}
	return true
}

// kwCompiledBinary (R6b): compiled/media extensions, NUL-binary blobs that
// are neither archives nor office/database files, and base64 files whose
// decoded head is an executable, image, PDF or wasm module.
func kwCompiledBinary(s Signals, ext string, binary bool) bool {
	if kwCompiledExts[ext] {
		return true
	}
	if binary && !kwArchiveExts[ext] && !kwOfficeDBExts[ext] {
		return true
	}
	if kwEncodedExts[ext] && s.Ctx != nil {
		for _, m := range kwBinaryMagic {
			if strings.HasPrefix(s.Ctx.B64Head, m) {
				return true
			}
		}
	}
	return false
}

// kwLockIntegrity (R7): in a lockfile, the value lies inside an integrity
// token on its line, and the token is not part of a URL or userinfo.
func kwLockIntegrity(s Signals, v string) bool {
	if !kwLockfiles[path.Base(s.File)] || s.Ctx == nil || s.Ctx.Line == "" {
		return false
	}
	line := s.Ctx.Line
	// Integrity tokens are short: look for one in a window around each
	// occurrence; a token cut by the window does not count.
	for _, i := range kwIndexAll(line, v) {
		lo, hi := max(0, i-kwWin), min(len(line), i+len(v)+kwWin)
		for _, m := range kwReIntegrity.FindAllStringIndex(line[lo:hi], -1) {
			a, b := lo+m[0], lo+m[1]
			if a > i || b < i+len(v) || (a == lo && lo > 0) || (b == hi && hi < len(line)) {
				continue
			}
			before, after := line[:a], line[b:]
			if strings.HasSuffix(before, "@") || strings.HasSuffix(before, "://") ||
				strings.HasPrefix(after, "@") || strings.HasPrefix(after, "://") {
				continue
			}
			return true
		}
	}
	return false
}

// kwTokensHaveDigits reports whether every token alternative of a keyword
// detector allows digits (TimezoneAPI's [a-zA-Z]{20} and Plivo's [A-Z]{20}
// do not, so letters-only values are normal there).
func kwTokensHaveDigits(rule string) bool {
	d, ok := kwDetectors[rule]
	if !ok || len(d.Tokens) == 0 {
		return false
	}
	for _, t := range d.Tokens {
		if !kwCharsetHasDigit(t.Charset) {
			return false
		}
	}
	return true
}

// kwCharsetHas reports whether a kwToken.Charset holds c. A '-' between two
// digits or two same-case letters is a range; a literal '-' only comes first.
func kwCharsetHas(cs string, c byte) bool {
	for i := 0; i < len(cs); i++ {
		if i+2 < len(cs) && cs[i+1] == '-' && kwAlnum(cs[i]) && kwAlnum(cs[i+2]) {
			if cs[i] <= c && c <= cs[i+2] {
				return true
			}
			i += 2
			continue
		}
		if cs[i] == c {
			return true
		}
	}
	return false
}

func kwCharsetHasDigit(cs string) bool {
	for c := byte('0'); c <= '9'; c++ {
		if kwCharsetHas(cs, c) {
			return true
		}
	}
	return false
}

func kwAlnum(c byte) bool {
	return '0' <= c && c <= '9' || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z'
}

// kwSingleCaseHex: only [0-9a-f] or only [0-9A-F].
func kwSingleCaseHex(v string) bool {
	if v == "" {
		return false
	}
	lower, upper := true, true
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case '0' <= c && c <= '9':
		case 'a' <= c && c <= 'f':
			upper = false
		case 'A' <= c && c <= 'F':
			lower = false
		default:
			return false
		}
	}
	return lower || upper
}

// kwBoundary: the text after a value does not continue it (no [A-Za-z0-9]
// or any of extra).
func kwBoundary(after, extra string) bool {
	if after == "" {
		return true
	}
	c := after[0]
	return !kwAlnum(c) && !strings.ContainsRune(extra, rune(c))
}

// kwIndexAll returns the start of each non-overlapping occurrence of v in s,
// at most kwMaxOcc of them (none for an empty v).
func kwIndexAll(s, v string) []int {
	if v == "" {
		return nil
	}
	var out []int
	for off := 0; len(out) < kwMaxOcc; {
		i := strings.Index(s[off:], v)
		if i < 0 {
			break
		}
		out = append(out, off+i)
		off += i + len(v)
	}
	return out
}

// kwExt is the lowercased extension, ignoring leading dots of the basename
// (".bin" has none), like Python's os.path.splitext.
func kwExt(file string) string {
	return path.Ext(strings.TrimLeft(path.Base(strings.ToLower(file)), "."))
}

func kwHasInt(xs []int, n int) bool {
	for _, x := range xs {
		if x == n {
			return true
		}
	}
	return false
}

func kwSet(xs ...string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}
