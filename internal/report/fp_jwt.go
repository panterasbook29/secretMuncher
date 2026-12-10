package report

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// JWT family (R11): header-only fragments, the jwt.io sample, expired tokens,
// malformed signatures and placeholder claims. Applies to every rule whose
// value holds a compact JWS (gitleaks jwt, generic-*, TruffleHog JWT, ...).

// jwtSampleSig is the HS256 signature of the jwt.io default example token, a
// published documentation constant.
const jwtSampleSig = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

var (
	// jwtToken finds a JOSE header and up to three more dot-separated
	// base64url segments. Segments may carry '=' padding (TruffleHog's JWT
	// detector allows it; without it a padded payload would end the match
	// early and look like a fragment).
	jwtToken = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+={0,2}(?:\.[A-Za-z0-9_-]*={0,2}){0,3}`)
	// jwtVendorPrefix: eyJ tokens wrapped in a vendor format are not JWTs
	// (Mapbox pk./sk., Grafana Cloud glc_).
	jwtVendorPrefix = regexp.MustCompile(`(?:^|[^A-Za-z0-9])(?:sk|pk|glc_)\.?$`)
	// jwtReservedMail: email domains reserved for documentation and tests.
	jwtReservedMail = regexp.MustCompile(`(?:\.test|\.example|\.invalid|\.localhost|(?:^|\.)example\.(?:com|org|net))$`)
	// jwtSecretKey: a top-level key no JOSE header has; base64url JSON with
	// such a key is a config or key blob, not a JWT.
	jwtSecretKey = regexp.MustCompile(`(?i)secret|passw|pwd|token|private|cred|api_?key`)
	jwtRSAAlg    = regexp.MustCompile(`^(?:RS|PS)\d+$`)
	// jwtEscapes: markdown escapes inside a token (`\_`, `\-`).
	jwtEscapes = strings.NewReplacer(`\_`, `_`, `\-`, `-`)
)

// jwtSigLens: base64url signature lengths (padding stripped) per alg. RSA
// lengths cover 1024, 2048, 3072, 4096 and 8192-bit keys; EdDSA covers
// Ed25519 (86) and Ed448 (152).
var jwtSigLens = map[string][]int{
	"HS256": {43}, "HS384": {64}, "HS512": {86},
	"ES256": {86}, "ES384": {128}, "ES512": {176},
	"EdDSA": {86, 152},
}

var jwtRSASigLens = []int{171, 342, 512, 683, 1366}

// jwtHeaderKeys: registered JWS header parameters (RFC 7515, 7518, 7519
// 5.3, 7797, 8225, 8555, 9118) plus a few common extras. A header-only value
// is dropped or demoted as a fragment only when every key is one of these: a
// base64url JSON blob with "alg" and e.g. "key" or "passphrase" is a config
// holding key material, not a JOSE header.
var jwtHeaderKeys = map[string]bool{
	"alg": true, "typ": true, "cty": true, "kid": true, "jku": true, "jwk": true,
	"x5u": true, "x5c": true, "x5t": true, "x5t#S256": true, "crit": true, "zip": true,
	"b64": true, "ppt": true, "url": true, "nonce": true, "svt": true,
	"epk": true, "apu": true, "apv": true, "iv": true, "tag": true, "p2s": true, "p2c": true,
	"iss": true, "sub": true, "aud": true, "iat": true, "exp": true, "jti": true, "ver": true,
}

// jwtPrivateJWK: members that only a private or symmetric JWK has.
var jwtPrivateJWK = []string{"d", "k", "p", "q", "dp", "dq", "qi", "oth"}

// jwtDemoNames are the jwt.io and textbook sample identities.
var jwtDemoNames = map[string]bool{"John Doe": true, "Jane Doe": true}

// jwtParts is the first JWS found in a value.
type jwtParts struct {
	tok string // the matched token, '=' padding kept
	hdr map[string]any
	alg string
	pay string // payload segment, padding stripped ("" when missing)
	sig string // signature segment, padding stripped ("" when missing)
	// cut: the match stopped on a standard-base64 or padding character (or
	// on a base64url one after '=' padding), so the token may go on and its
	// segment count and signature length cannot be judged.
	cut bool
}

// jwtParse finds the first eyJ token of a value (markdown escapes \_ and \-
// undone) and keeps it only when it is not wrapped in a vendor prefix and its
// first segment is a JWS header.
func jwtParse(secret string) (jwtParts, bool) {
	v := jwtEscapes.Replace(secret)
	loc := jwtToken.FindStringIndex(v)
	if loc == nil || jwtVendorPrefix.MatchString(v[:loc[0]]) {
		return jwtParts{}, false
	}
	p := jwtParts{tok: v[loc[0]:loc[1]]}
	if loc[1] < len(v) {
		c := v[loc[1]]
		p.cut = c == '+' || c == '/' || c == '=' || jwtIsB64(c)
	}
	segs := strings.Split(p.tok, ".")
	hdr := jwtObject(segs[0])
	alg, ok := hdr["alg"].(string)
	if !ok || !jwtIsJWSHeader(hdr) {
		return jwtParts{}, false
	}
	p.hdr, p.alg = hdr, alg
	if len(segs) > 1 {
		p.pay = strings.TrimRight(segs[1], "=")
	}
	if len(segs) > 2 {
		p.sig = strings.TrimRight(segs[2], "=")
	}
	return p, true
}

// jwtAdjs: header-only fragments, published samples, expired tokens,
// malformed signatures, placeholder claims.
func jwtAdjs(s Signals, class string) []Adj {
	p, ok := jwtParse(s.Secret)
	if !ok {
		return nil
	}

	// (a) fragment: no payload or no signature.
	if p.pay == "" || p.sig == "" {
		return jwtFragment(s, p)
	}

	// (b) the jwt.io sample signature.
	if p.sig == jwtSampleSig {
		return []Adj{{Reason: "published sample JWT", Outcome: OutcomeDrop}}
	}

	var out []Adj
	// (d) signature length impossible for the alg. Not judged when the token
	// may go on, in the value or on the line (a scanner's \b stops a
	// standard-base64 signature at '+' or '/').
	if !p.cut && !jwtLineCut(jwtLine(s), p.tok) {
		want := jwtSigLens[p.alg]
		if want == nil && jwtRSAAlg.MatchString(p.alg) {
			want = jwtRSASigLens
		}
		if want != nil && !slices.Contains(want, len(p.sig)) {
			out = append(out, Adj{Reason: "malformed JWT signature", Outcome: OutcomeNoise})
		}
	}

	claims := jwtObject(p.pay)
	if claims == nil {
		return out
	}
	// (c) expired at run time (exp in seconds, or milliseconds above 1e11).
	if exp, ok := claims["exp"].(float64); ok && !s.RunCreated.IsZero() {
		if exp > 1e11 {
			exp /= 1000
		}
		if exp < float64(s.RunCreated.Unix()) {
			out = append(out, Adj{Points: -3, Reason: "expired JWT"})
		}
	}
	// (f) placeholder claims.
	if jwtDemoClaims(claims) {
		out = append(out, Adj{Points: -4, Reason: "placeholder claims", Placeholder: true})
	}
	return out
}

// jwtFragment is R11(a) for a token without payload or signature: drop when
// the line shows it and no longer token starting with it; -4 when there is no
// line to check (or the line does not show it, e.g. a decoded TruffleHog
// hit). Nothing when the token may go on past the value, or when the header
// has keys no JOSE header has.
func jwtFragment(s Signals, p jwtParts) []Adj {
	if p.cut || !jwtPlainHeader(p.hdr) {
		return nil
	}
	reason := "JWT fragment (header only)"
	switch {
	case p.pay != "":
		reason = "JWT fragment (no signature)"
	case p.sig != "":
		reason = "JWT fragment (no payload)"
	}
	found, longer := jwtOnLine(jwtLine(s), strings.TrimRight(p.tok, "."))
	switch {
	case longer:
		return nil
	case found:
		return []Adj{{Reason: reason, Outcome: OutcomeDrop}}
	}
	return []Adj{{Points: -4, Reason: "JWT fragment"}}
}

// jwtLine is the context line with markdown escapes undone ("" if none).
func jwtLine(s Signals) string {
	if s.Ctx == nil {
		return ""
	}
	return jwtEscapes.Replace(s.Ctx.Line)
}

// jwtPlainHeader: every key of the header is a JOSE header parameter.
func jwtPlainHeader(h map[string]any) bool {
	for k := range h {
		if !jwtHeaderKeys[k] {
			return false
		}
	}
	return true
}

// jwtLineCut reports an occurrence of tok on the line that goes on with a
// base64 character or padding, so the value is a cut-off token.
func jwtLineCut(line, tok string) bool {
	if tok == "" {
		return false
	}
	for off := 0; off < len(line); {
		j := strings.Index(line[off:], tok)
		if j < 0 {
			return false
		}
		if end := off + j + len(tok); end < len(line) {
			if c := line[end]; c == '+' || c == '/' || c == '=' || jwtIsB64(c) {
				return true
			}
		}
		off += j + 1
	}
	return false
}

// jwtIsB64 reports a base64url character: the token regex only stops on one
// after it consumed '=' padding, so the run goes on.
func jwtIsB64(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// jwtObject base64url-decodes a segment into a JSON object; nil otherwise.
func jwtObject(seg string) map[string]any {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(seg, "="))
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}

// jwtIsJWSHeader rejects decoded objects that carry "alg" but are not a JWS
// header: JWE (enc), JWK (kty), a header embedding a private JWK, or config
// blobs with secret-named keys.
func jwtIsJWSHeader(h map[string]any) bool {
	if _, ok := h["enc"]; ok {
		return false
	}
	if _, ok := h["kty"]; ok {
		return false
	}
	// An embedded "jwk" is a public key (DPoP, ACME); one with private
	// members is key material.
	if jwk, ok := h["jwk"].(map[string]any); ok {
		for _, k := range jwtPrivateJWK {
			if _, ok := jwk[k]; ok {
				return false
			}
		}
	}
	for k := range h {
		if jwtSecretKey.MatchString(k) {
			return false
		}
	}
	return true
}

// jwtOnLine looks for the token prefix on the context line. found: it
// occurs. longer: one occurrence continues into a full three-segment token
// (non-empty payload and signature), runs into the end of the clipped line
// past the prefix, or goes on with '+' or '/', so it may be one.
func jwtOnLine(line, prefix string) (found, longer bool) {
	line = strings.TrimRight(line, " \t\r\n")
	if line == "" || prefix == "" {
		return false, false
	}
	for off := 0; off < len(line); {
		j := strings.Index(line[off:], prefix)
		if j < 0 {
			break
		}
		i := off + j
		found = true
		end := i
		for end < len(line) && (jwtIsB64(line[end]) || line[end] == '.' || line[end] == '=') {
			end++
		}
		if end < len(line) && (line[end] == '+' || line[end] == '/') {
			// A standard-base64 run (or a URL path) goes on: the value
			// may be a slice of it, not a token on its own.
			return true, true
		}
		run := line[i:end]
		if ext := run[len(prefix):]; ext != "" {
			segs := strings.Split(run, ".")
			if len(segs) >= 3 && strings.Trim(segs[1], "=") != "" && strings.Trim(segs[2], "=") != "" {
				return true, true
			}
			if end == len(line) && strings.Trim(ext, ".=") != "" {
				return true, true
			}
		}
		off = i + 1
	}
	return found, false
}

// jwtDemoClaims: the jwt.io sample subject, textbook names, or an email claim
// on a reserved domain.
func jwtDemoClaims(c map[string]any) bool {
	if sub, _ := c["sub"].(string); sub == "1234567890" {
		return true
	}
	if name, _ := c["name"].(string); jwtDemoNames[name] {
		return true
	}
	for _, val := range c {
		str, ok := val.(string)
		if !ok {
			continue
		}
		if at := strings.LastIndexByte(str, '@'); at >= 0 && jwtReservedMail.MatchString(strings.ToLower(str[at+1:])) {
			return true
		}
	}
	return false
}
