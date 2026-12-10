package report

import (
	"encoding/base64"
	"hash/crc32"
	"regexp"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/locctx"
)

// Constants family: public armor (R8), structured placeholder tokens (R12g),
// GitHub token checksums (R12h), AWS key IDs (R16), published documentation
// constants and CryptoAPI wrapped session keys (R23).

// cpDocConstants are values published in standards and vendor documentation.
// A value that contains one is a copy of the documentation, never a secret.
var cpDocConstants = []string{
	// RFC 6749 section 4.1.4: example access and refresh tokens.
	"2YotnFZFEjr1zCsicMWpAA",
	"tGzv3JOkF0XG5Qx2TlKWIA",
	// RFC 6455 section 1.3: sample Sec-WebSocket-Key nonce and its accept value.
	"dGhlIHNhbXBsZSBub25jZQ==",
	"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
	// jwt.io: signature of the HS256 sample token ("your-256-bit-secret").
	"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
	// AWS documentation example credentials (IAM/CLI and S3 SigV4 pages).
	"AKIAIOSFODNN7EXAMPLE",
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	"AKIAI44QH8DHBEXAMPLE",
	"je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY",
}

// cpPublicArmor are BEGIN labels of blocks that hold only public material.
var cpPublicArmor = map[string]bool{
	"PGP PUBLIC KEY BLOCK": true, "PUBLIC KEY": true, "RSA PUBLIC KEY": true,
	"CERTIFICATE": true, "TRUSTED CERTIFICATE": true, "X509 CRL": true,
	"CERTIFICATE REQUEST": true, "NEW CERTIFICATE REQUEST": true,
	"PGP SIGNATURE": true, "PGP MESSAGE": true, "SSH2 PUBLIC KEY": true,
}

// cpArmorExempt are private-key rules: never dropped by the armor check.
var cpArmorExempt = map[string]bool{"private-key": true, "PrivateKey": true, "GitHubApp": true}

var (
	// cpReStructuredPlaceholder: a placeholder word right after a fixed token
	// prefix. The prefix is case-sensitive (it is the real format); the word is not.
	cpReStructuredPlaceholder = regexp.MustCompile(`^(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|AKIA|ASIA|sk_live_|sk_test_|rk_live_|xox[abposr]-)(?i:fake|dummy|example|xxxx)`)
	// cpReGitHubToken: whole GitHub tokens that carry a CRC32 checksum in
	// their last 6 chars. Refresh tokens (ghr_) are 76 chars after the prefix:
	// a 36-char ghr_ value is gitleaks' fixed-length cut of a longer token.
	cpReGitHubToken = regexp.MustCompile(`^(?:gh[pous]_[A-Za-z0-9]{36}|ghr_[A-Za-z0-9]{76})$`)
	cpReBase64      = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
	cpReIISConfig   = regexp.MustCompile(`(?i)(^|/)\.vs/.*applicationhost\.config$`)
)

const cpBase62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// constantAdjs: public armor, published documentation constants, CryptoAPI
// wrapped keys, structured placeholder tokens, GitHub token checksums, AWS
// example keys and key IDs without a secret.
func constantAdjs(s Signals, class string) []Adj {
	var out []Adj
	v := cpValue(s.Secret)

	// R23: published documentation constants (any rule).
	if cpHasDocConstant(s.Secret) {
		out = append(out, Adj{Reason: "published documentation constant", Outcome: OutcomeDrop})
	}
	// R23: CryptoAPI SIMPLEBLOB (session key wrapped by a machine key).
	if (class == ClassGeneric && cpSimpleBlob(v)) || cpIISSessionKey(s, v) {
		out = append(out, Adj{Reason: "machine-key-wrapped session key", Outcome: OutcomeDrop})
	}
	// R8: the value lies inside a public key, certificate or signature block,
	// or is the key field of an ssh public-key line.
	if class != ClassSpecific && !cpArmorExempt[s.Rule] && s.Ctx != nil &&
		(cpPublicArmor[cpArmorLabel(s.Ctx.Armor)] || s.Ctx.SSHField) {
		out = append(out, Adj{Reason: "inside public key/cert armor", Outcome: OutcomeDrop})
	}
	// R12h: GitHub tokens with a wrong built-in checksum were made by hand.
	// A value the line shows continuing was cut by a fixed-length rule.
	if cpReGitHubToken.MatchString(v) && !cpGitHubChecksumOK(v) && !cpContinues(s.Ctx, v) {
		out = append(out, Adj{Reason: "invalid GitHub token checksum", Outcome: OutcomeNoise})
	}
	// R12g: a placeholder word right after a fixed token prefix.
	if cpReStructuredPlaceholder.MatchString(v) {
		out = append(out, Adj{Reason: "placeholder in structured token", Outcome: OutcomeNoise})
	}
	// R16: AWS access key IDs.
	if s.Rule == "aws-access-token" {
		switch {
		case strings.Contains(strings.ToUpper(v), "EXAMPLE"):
			out = append(out, Adj{Reason: "AWS example key ID", Outcome: OutcomeNoise})
		case s.Ctx != nil && s.Ctx.Literal && !s.Ctx.AWSNearby && !s.CommitHas40:
			// Only when the blob was searched: no 40-char secret within 5
			// lines, and no other finding in the commit has one.
			out = append(out, Adj{Points: -2, Reason: "key ID without secret"})
		}
	}
	return out
}

// cpValue is the secret without surrounding whitespace and quotes.
func cpValue(secret string) string {
	return strings.Trim(strings.TrimSpace(secret), "\"'`")
}

// cpHasDocConstant reports a value that contains a published documentation constant.
func cpHasDocConstant(secret string) bool {
	for _, c := range cpDocConstants {
		if strings.Contains(secret, c) {
			return true
		}
	}
	return false
}

// cpSimpleBlob reports a base64 value whose bytes start with a CryptoAPI
// SIMPLEBLOB header: bType 0x01, bVersion 0x02, reserved 0, aiKeyAlg a
// symmetric cipher (0x66xx block, 0x68xx stream), wrapped with CALG_RSA_KEYX.
func cpSimpleBlob(v string) bool {
	if len(v) < 16 || !cpReBase64.MatchString(v) {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(v[:16]) // 16 chars = the 12 header bytes
	if err != nil || len(b) < 12 {
		return false
	}
	if b[0] != 0x01 || b[1] != 0x02 || b[2] != 0 || b[3] != 0 {
		return false
	}
	if b[8] != 0x00 || b[9] != 0xA4 || b[10] != 0 || b[11] != 0 {
		return false
	}
	alg := uint32(b[4]) | uint32(b[5])<<8 | uint32(b[6])<<16 | uint32(b[7])<<24
	return (alg >= 0x6600 && alg <= 0x66FF) || (alg >= 0x6800 && alg <= 0x68FF)
}

// cpIISSessionKey reports the sessionKey attribute of a Visual Studio IIS
// Express applicationhost.config: a SIMPLEBLOB (base64 "AQIAA") that only the
// machine that wrote it can unwrap.
func cpIISSessionKey(s Signals, v string) bool {
	if !strings.HasPrefix(v, "AQIAA") || !cpReIISConfig.MatchString(s.File) {
		return false
	}
	if strings.Contains(s.Match, "sessionKey=") {
		return true
	}
	// TruffleHog has no match text: fall back to the captured line.
	return s.Match == "" && s.Ctx != nil && strings.Contains(s.Ctx.Line, "sessionKey=")
}

// cpContinues reports a value that the captured line shows followed by more
// token characters ([A-Za-z0-9_]): the scanner cut a longer token, so a
// checksum over the cut cannot be judged.
func cpContinues(ctx *locctx.Ctx, v string) bool {
	if ctx == nil || v == "" {
		return false
	}
	line := ctx.Line
	for off := 0; off <= len(line); {
		i := strings.Index(line[off:], v)
		if i < 0 {
			return false
		}
		end := off + i + len(v)
		if end < len(line) && cpIsTokenByte(line[end]) {
			return true
		}
		off += i + 1
	}
	return false
}

func cpIsTokenByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// cpArmorLabel normalises a BEGIN label: upper case, single spaces.
func cpArmorLabel(label string) string {
	return strings.Join(strings.Fields(strings.ToUpper(label)), " ")
}

// cpGitHubChecksumOK checks the checksum of a gh[pousr]_ token: the last 6
// chars are base62(CRC32-IEEE(the chars between the prefix and them)),
// left-padded with '0'. Genuine GitHub-issued tokens always pass.
func cpGitHubChecksumOK(token string) bool {
	_, body, ok := strings.Cut(token, "_")
	if !ok || len(body) <= 6 {
		return false
	}
	content, sum := body[:len(body)-6], body[len(body)-6:]
	return cpBase62Encode(crc32.ChecksumIEEE([]byte(content)), 6) == sum
}

// cpBase62Encode encodes n in base62 (0-9A-Za-z), fixed width.
func cpBase62Encode(n uint32, width int) string {
	b := make([]byte, width)
	for i := width - 1; i >= 0; i-- {
		b[i] = cpBase62[n%62]
		n /= 62
	}
	return string(b)
}
