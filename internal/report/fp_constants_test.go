package report

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/locctx"
)

// cpAdjSummary flattens adjustments for comparison: outcome:reason or points:reason.
func cpAdjSummary(adjs []Adj) []string {
	var out []string
	for _, a := range adjs {
		if a.Outcome != "" {
			out = append(out, a.Outcome+":"+a.Reason)
		} else {
			out = append(out, fmt.Sprintf("%+g:%s", a.Points, a.Reason))
		}
		if a.Placeholder {
			out = append(out, "placeholder-flag:"+a.Reason)
		}
	}
	return out
}

func cpSame(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Synthetic values (never real credentials).
const (
	cpTestGHBody   = "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE" // 30 chars
	cpTestGHSum    = "3uamqQ"                         // base62(CRC32(body)), computed independently
	cpTestGHBody2  = "Xk29pQ7mZ1vRbN4cT8wLs0dHf5jYgU"
	cpTestGHSum2   = "006DSh" // checksum with leading zeros
	cpTestGHRBody  = cpTestGHBody + cpTestGHBody2 + "Mn3Bv8Cx1Z"
	cpTestGHRSum   = "2hKUNX"
	cpTestTLyValue = "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29pQ7mZ1vRbN4cT8wLs0dHf5jY" // 60 chars
)

// cpTestDoc returns the published documentation constant with this prefix.
func cpTestDoc(prefix string) string {
	for _, c := range cpDocConstants {
		if strings.HasPrefix(c, prefix) {
			return c
		}
	}
	panic("no documentation constant " + prefix)
}

func cpSimpleBlobValue(alg [4]byte) string {
	b := []byte{0x01, 0x02, 0x00, 0x00, alg[0], alg[1], alg[2], alg[3], 0x00, 0xA4, 0x00, 0x00}
	for i := 0; i < 32; i++ {
		b = append(b, byte(i*37+11))
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestCpConstantAdjs(t *testing.T) {
	jwtSample := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0." + cpTestDoc("SflKxw")
	aesBlob := cpSimpleBlobValue([4]byte{0x10, 0x66, 0x00, 0x00}) // CALG_AES_256
	rc4Blob := cpSimpleBlobValue([4]byte{0x01, 0x68, 0x00, 0x00}) // CALG_RC4
	rsaBlob := cpSimpleBlobValue([4]byte{0x00, 0xA4, 0x00, 0x00}) // CALG_RSA_KEYX: not a session key
	var random []byte
	for i := 0; i < 44; i++ {
		random = append(random, byte(i*53+7))
	}
	randomB64 := base64.StdEncoding.EncodeToString(random)
	iisFile := "src/.vs/Shop/config/applicationhost.config"

	cases := []struct {
		name  string
		s     Signals
		class string
		want  []string
	}{
		// R23 documentation constants.
		{"jwt.io sample signature in a JWT", Signals{Rule: "jwt", Secret: jwtSample}, ClassSpecific, []string{"drop:published documentation constant"}},
		{"RFC 6749 token in a generic value", Signals{Rule: "generic-api-key", Secret: "cwt=" + cpTestDoc("2Yotn")}, ClassGeneric, []string{"drop:published documentation constant"}},
		{"RFC 6455 accept value", Signals{Rule: "generic-api-key", Secret: cpTestDoc("s3pPLM")}, ClassGeneric, []string{"drop:published documentation constant"}},
		{"synthetic 22-char token is not a constant", Signals{Rule: "generic-api-key", Secret: "Q7mZpL2xVb9KtR4nWc8YhJ"}, ClassGeneric, nil},

		// R23 CryptoAPI SIMPLEBLOB and IIS Express sessionKey.
		{"SIMPLEBLOB AES session key", Signals{Rule: "generic-api-key", Secret: aesBlob}, ClassGeneric, []string{"drop:machine-key-wrapped session key"}},
		{"SIMPLEBLOB RC4 session key, quoted", Signals{Rule: "generic-api-key", Secret: `"` + rc4Blob + `"`}, ClassGeneric, []string{"drop:machine-key-wrapped session key"}},
		{"SIMPLEBLOB header with a non-session ALG_ID", Signals{Rule: "generic-api-key", Secret: rsaBlob}, ClassGeneric, nil},
		{"random base64 is not a SIMPLEBLOB", Signals{Rule: "generic-api-key", Secret: randomB64}, ClassGeneric, nil},
		{"SIMPLEBLOB under a keyword detector, other file", Signals{Rule: "Box", Secret: aesBlob, File: "app/config.xml"}, ClassKeyword, nil},
		{"applicationhost.config sessionKey", Signals{Rule: "Box", Secret: aesBlob, File: iisFile, Match: `sessionKey="` + aesBlob + `"`}, ClassKeyword, []string{"drop:machine-key-wrapped session key"}},
		{"applicationhost.config sessionKey from the ctx line", Signals{Rule: "Box", Scanner: "trufflehog", Secret: aesBlob, File: iisFile, Ctx: &locctx.Ctx{Line: `<sessionState sessionKey="` + aesBlob + `" />`}}, ClassKeyword, []string{"drop:machine-key-wrapped session key"}},
		{"applicationhost.config without sessionKey", Signals{Rule: "Box", Secret: aesBlob, File: iisFile, Match: `password="` + aesBlob + `"`}, ClassKeyword, nil},
		{"sessionKey outside .vs", Signals{Rule: "Box", Secret: aesBlob, File: "config/applicationhost.config", Match: `sessionKey="` + aesBlob + `"`}, ClassKeyword, nil},

		// R8 public armor.
		{"TLy inside a PGP public key block", Signals{Rule: "TLy", Secret: cpTestTLyValue, Ctx: &locctx.Ctx{Armor: "PGP PUBLIC KEY BLOCK"}}, ClassKeyword, []string{"drop:inside public key/cert armor"}},
		{"armor label is normalised", Signals{Rule: "TLy", Secret: cpTestTLyValue, Ctx: &locctx.Ctx{Armor: " pgp  public key block"}}, ClassKeyword, []string{"drop:inside public key/cert armor"}},
		{"generic inside a certificate", Signals{Rule: "generic-api-key", Secret: cpTestTLyValue, Ctx: &locctx.Ctx{Armor: "CERTIFICATE"}}, ClassGeneric, []string{"drop:inside public key/cert armor"}},
		{"generic in the SSH2 4-dash armor", Signals{Rule: "generic-api-key", Secret: cpTestTLyValue, Ctx: &locctx.Ctx{Armor: "SSH2 PUBLIC KEY"}}, ClassGeneric, []string{"drop:inside public key/cert armor"}},
		{"generic ssh public-key field", Signals{Rule: "generic-api-key", Secret: "AAAAC3NzaC1lZDI1NTE5AAAAIQ7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29",
			Ctx: &locctx.Ctx{SSHField: true, Line: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIQ7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29 user@host.test"}}, ClassGeneric, []string{"drop:inside public key/cert armor"}},
		{"private-key rule inside the same block", Signals{Rule: "private-key", Secret: cpTestTLyValue, Ctx: &locctx.Ctx{Armor: "PGP PUBLIC KEY BLOCK"}}, ClassSpecific, nil},
		{"private-key rule is exempt even if not specific", Signals{Rule: "PrivateKey", Secret: cpTestTLyValue, Ctx: &locctx.Ctx{Armor: "PUBLIC KEY"}}, ClassKeyword, nil},
		{"GitHubApp is exempt", Signals{Rule: "GitHubApp", Secret: cpTestTLyValue, Ctx: &locctx.Ctx{Armor: "CERTIFICATE"}}, ClassGeneric, nil},
		{"specific detector inside a certificate", Signals{Rule: "Slack", Secret: cpTestTLyValue, Ctx: &locctx.Ctx{Armor: "CERTIFICATE"}}, ClassSpecific, nil},
		{"generic inside a private key block", Signals{Rule: "generic-api-key", Secret: cpTestTLyValue, Ctx: &locctx.Ctx{Armor: "RSA PRIVATE KEY"}}, ClassGeneric, nil},
		{"no context, no armor drop", Signals{Rule: "TLy", Secret: cpTestTLyValue}, ClassKeyword, nil},

		// R12h GitHub checksum.
		{"ghp_ with a valid checksum", Signals{Rule: "Github", Secret: "ghp_" + cpTestGHBody + cpTestGHSum}, ClassSpecific, nil},
		{"ghp_ with a zero-padded valid checksum", Signals{Rule: "github-pat", Secret: "ghp_" + cpTestGHBody2 + cpTestGHSum2}, ClassSpecific, nil},
		{"gho_/ghs_ checksum ignores the prefix", Signals{Rule: "Github", Secret: "ghs_" + cpTestGHBody + cpTestGHSum}, ClassSpecific, nil},
		{"ghr_ 76-char refresh token with a valid checksum", Signals{Rule: "Github", Secret: "ghr_" + cpTestGHRBody + cpTestGHRSum}, ClassSpecific, nil},
		{"ghp_ with the last char changed", Signals{Rule: "Github", Secret: "ghp_" + cpTestGHBody + "3uamqR"}, ClassSpecific, []string{"noise:invalid GitHub token checksum"}},
		{"quoted ghu_ with a bad checksum", Signals{Rule: "generic-api-key", Secret: `'ghu_` + cpTestGHBody + `000000'`}, ClassGeneric, []string{"noise:invalid GitHub token checksum"}},
		{"ghr_ refresh token with a bad checksum", Signals{Rule: "Github", Secret: "ghr_" + cpTestGHRBody + "2hKUNY"}, ClassSpecific, []string{"noise:invalid GitHub token checksum"}},
		{"other length is not checked", Signals{Rule: "Github", Secret: "ghp_" + cpTestGHBody + "3uamq"}, ClassSpecific, nil},

		// R12g placeholder after a structured prefix (the bad checksum also fires).
		{"ghp_FAKE token", Signals{Rule: "Github", Secret: "ghp_FAKEtokenFAKEtokenFAKEtokenFAKEtoken"}, ClassSpecific, []string{"noise:invalid GitHub token checksum", "noise:placeholder in structured token"}},
		{"xoxb- dummy", Signals{Rule: "slack-bot-token", Secret: "xoxb-dummy-Q7mZpL2xVb9K"}, ClassSpecific, []string{"noise:placeholder in structured token"}},
		{"sk_live_ xxxx", Signals{Rule: "stripe-access-token", Secret: "sk_live_" + "xxxxxxxxxxxxxxxxxxxxxxxx"}, ClassSpecific, []string{"noise:placeholder in structured token"}},
		{"glpat- Example", Signals{Rule: "gitlab-pat", Secret: "glpat-ExampleQ7mZpL2xVb9K"}, ClassSpecific, []string{"noise:placeholder in structured token"}},
		{"prefix is case-sensitive", Signals{Rule: "generic-api-key", Secret: "asiaExampleTravel2024"}, ClassGeneric, nil},
		{"placeholder word not right after the prefix", Signals{Rule: "Github", Secret: "ghp_Q7mZfake" + cpTestGHBody[8:] + cpTestGHSum}, ClassSpecific, []string{"noise:invalid GitHub token checksum"}},
		{"makefake is not a structured placeholder", Signals{Rule: "generic-api-key", Secret: "makefakeQ7mZpL2x"}, ClassGeneric, nil},

		// R16 AWS key IDs.
		{"AWS key ID alone", Signals{Rule: "aws-access-token", Secret: "AKIA" + "Q7MZPL2XVB9KTR4N", Ctx: &locctx.Ctx{Kind: "text", Literal: true}}, ClassSpecific, []string{"-2:key ID without secret"}},
		{"AWS key ID with a 40-char token nearby", Signals{Rule: "aws-access-token", Secret: "AKIA" + "Q7MZPL2XVB9KTR4N", Ctx: &locctx.Ctx{Kind: "text", Literal: true, AWSNearby: true}}, ClassSpecific, nil},
		{"AWS key ID with a secret in the commit", Signals{Rule: "aws-access-token", Secret: "AKIA" + "Q7MZPL2XVB9KTR4N", CommitHas40: true, Ctx: &locctx.Ctx{Kind: "text", Literal: true}}, ClassSpecific, nil},
		{"AWS key ID, blob not searched", Signals{Rule: "aws-access-token", Secret: "AKIA" + "Q7MZPL2XVB9KTR4N", Ctx: &locctx.Ctx{Kind: "missing"}}, ClassSpecific, nil},
		{"AWS key ID, no context", Signals{Rule: "aws-access-token", Secret: "AKIA" + "Q7MZPL2XVB9KTR4N"}, ClassSpecific, nil},
		{"AWS key ID containing EXAMPLE", Signals{Rule: "aws-access-token", Secret: "AKIA" + "Q7MZPL2XV" + "EXAMPLE", Ctx: &locctx.Ctx{Kind: "text", Literal: true}}, ClassSpecific, []string{"noise:AWS example key ID"}},
		{"AWS key ID starting with EXAMPLE", Signals{Rule: "aws-access-token", Secret: "AKIA" + "EXAMPLE" + "Q7MZPL2XV", Ctx: &locctx.Ctx{Kind: "text", Literal: true}}, ClassSpecific, []string{"noise:placeholder in structured token", "noise:AWS example key ID"}},
		{"AWS docs key ID", Signals{Rule: "aws-access-token", Secret: cpTestDoc("AKIAIOSF")}, ClassSpecific, []string{"drop:published documentation constant", "noise:AWS example key ID"}},
		{"TruffleHog AWS is not a lone key ID", Signals{Rule: "AWS", Secret: "AKIA" + "Q7MZPL2XVB9KTR4N", Ctx: &locctx.Ctx{Kind: "text", Literal: true}}, ClassSpecific, nil},
	}
	for _, c := range cases {
		got := cpAdjSummary(constantAdjs(c.s, c.class))
		if !cpSame(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestCpDocConstantsDrop(t *testing.T) {
	for _, c := range cpDocConstants {
		for _, class := range []string{ClassGeneric, ClassKeyword, ClassSpecific} {
			adjs := constantAdjs(Signals{Rule: "generic-api-key", Secret: "x=" + c + ";"}, class)
			if len(adjs) == 0 || adjs[0].Outcome != OutcomeDrop {
				t.Errorf("constant %d (%s): no drop: %q", len(c), class, cpAdjSummary(adjs))
			}
		}
	}
}

func TestCpGitHubChecksum(t *testing.T) {
	if !cpGitHubChecksumOK("ghp_" + cpTestGHBody + cpTestGHSum) {
		t.Error("valid checksum rejected")
	}
	if cpGitHubChecksumOK("ghp_" + cpTestGHBody + "3uamqR") {
		t.Error("bad checksum accepted")
	}
	if cpGitHubChecksumOK("ghp") || cpGitHubChecksumOK("ghp_12345") {
		t.Error("short token accepted")
	}
	if got := cpBase62Encode(0, 6); got != "000000" {
		t.Errorf("base62(0) = %q", got)
	}
	if got := cpBase62Encode(61, 6); got != "00000z" {
		t.Errorf("base62(61) = %q", got)
	}
	if got := cpBase62Encode(62, 6); got != "000010" {
		t.Errorf("base62(62) = %q", got)
	}
}

// TestCpConstantRankOutcome checks the outcomes through Rank: drop beats noise.
func TestCpConstantRankOutcome(t *testing.T) {
	r := Rank(Signals{Rule: "aws-access-token", Scanner: "gitleaks", Secret: cpTestDoc("AKIAIOSF"), File: "README.md"})
	if r.Outcome != OutcomeDrop || r.Why != "published documentation constant" {
		t.Errorf("AWS docs key: outcome %q (%q)", r.Outcome, r.Why)
	}
	r = Rank(Signals{Rule: "Github", Scanner: "trufflehog", Secret: "ghp_" + cpTestGHBody + "3uamqR", File: "ci.yml"})
	if r.Outcome != OutcomeNoise || r.Why != "invalid GitHub token checksum" {
		t.Errorf("bad checksum: outcome %q (%q)", r.Outcome, r.Why)
	}
	r = Rank(Signals{Rule: "Github", Scanner: "trufflehog", Secret: "ghp_" + cpTestGHBody + cpTestGHSum, File: "ci.yml"})
	if r.Outcome != "" {
		t.Errorf("valid token: outcome %q (%q)", r.Outcome, r.Why)
	}
}

// cpTestJWT builds a synthetic HS256-shaped JWT with the given payload and a
// synthetic 43-char signature (never a real token).
func cpTestJWT(payload string) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc.EncodeToString([]byte(payload)) + "." + "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29pQ7mZ1v"
}

// TestCpTruePositivesKept: realistic synthetic secrets must not be dropped or
// noised by this family, alone or through Rank.
func TestCpTruePositivesKept(t *testing.T) {
	kms := []byte{0x01, 0x02, 0x02, 0x00} // AWS KMS ciphertext blob header, not a SIMPLEBLOB
	for i := 0; i < 40; i++ {
		kms = append(kms, byte(i*29+3))
	}
	kmsB64 := base64.StdEncoding.EncodeToString(kms)
	pem := cpTestPEM("RSA PRIVATE KEY", cpTestB64Lines("cp-tp-key", 25), "\n")
	ghs := "ghs_" + cpTestGHBody + "3uamqR" // bad checksum on its own
	ghr36 := "ghr_" + cpTestGHBody + "Xk29pQ"
	cases := []struct {
		name  string
		s     Signals
		class string
	}{
		{"40-char token assigned to API_KEY in app/config.py", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29pQ7m",
			Match: `API_KEY = "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29pQ7m"`, File: "app/config.py", Ctx: &locctx.Ctx{Kind: "text", Literal: true, Line: `API_KEY = "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29pQ7m"`}}, ClassGeneric},
		{"postgres URI with a real host and password", Signals{Rule: "Postgres", Scanner: "trufflehog", Secret: "postgres://svc_app:Q7mZpL2xVb9KtR4n@db1.acme-corp.io:5432/orders", File: "deploy/.env"}, ClassSpecific},
		{"JWT with a future exp", Signals{Rule: "jwt", Scanner: "gitleaks", Secret: cpTestJWT(`{"sub":"svc-42","exp":4102444800}`), File: "app/client.go"}, ClassSpecific},
		{"AWS key ID with its secret nearby", Signals{Rule: "aws-access-token", Scanner: "gitleaks", Secret: "AKIA" + "Q7MZPL2XVB9KTR4N", File: "app/settings.py", Ctx: &locctx.Ctx{Kind: "text", Literal: true, AWSNearby: true}}, ClassSpecific},
		{"AWS secret-shaped generic value", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: "Q7mZpL2xVb9KtR4n/Wc8YhJ3sDf6GaE1uXk29pQ7", File: "app/settings.py"}, ClassGeneric},
		{"valid ghp_ token", Signals{Rule: "github-pat", Scanner: "gitleaks", Secret: "ghp_" + cpTestGHBody + cpTestGHSum, File: ".github/workflows/ci.yml"}, ClassSpecific},
		{"ghr_ cut to 36 chars by gitleaks", Signals{Rule: "github-refresh-token", Scanner: "gitleaks", Secret: ghr36, File: "app/auth.py"}, ClassSpecific},
		{"ghs_ the line shows continuing", Signals{Rule: "github-app-token", Scanner: "gitleaks", Secret: ghs, File: "app/auth.py",
			Ctx: &locctx.Ctx{Kind: "text", Literal: true, Line: `token = "` + ghs + `Xk29pQ7mZ1vRbN4c"`}}, ClassSpecific},
		{"slack bot token", Signals{Rule: "slack-bot-token", Scanner: "gitleaks", Secret: "xoxb-" + "2048193746205-4093857261034-Q7mZpL2xVb9KtR4nWc8YhJ3s", File: "bot/config.js"}, ClassSpecific},
		{"stripe live key", Signals{Rule: "stripe-access-token", Scanner: "gitleaks", Secret: "sk_live_" + "Q7mZpL2xVb9KtR4nWc8YhJ3s", File: "billing/keys.rb"}, ClassSpecific},
		{"KMS ciphertext is not a SIMPLEBLOB", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: kmsB64, File: "infra/secrets.tf"}, ClassGeneric},
		{"AQIAA value outside .vs", Signals{Rule: "Box", Scanner: "trufflehog", Secret: "AQIAAQ7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1u", File: "web/applicationhost.config",
			Ctx: &locctx.Ctx{Kind: "text", Literal: true, Line: `sessionKey="AQIAAQ7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1u"`}}, ClassKeyword},
		{"generic value in the cleartext of a signed message", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: "Q7mZpL2xVb9KtR4nWc8YhJ3s", File: "notes.asc", Ctx: &locctx.Ctx{Kind: "text", Literal: true, Armor: "PGP SIGNED MESSAGE"}}, ClassGeneric},
		{"private key with a body", Signals{Rule: "private-key", Scanner: "gitleaks", Secret: pem, File: "deploy/id_rsa", Ctx: &locctx.Ctx{Kind: "text", Literal: true, Armor: "RSA PRIVATE KEY"}}, ClassSpecific},
	}
	for _, c := range cases {
		if got := cpAdjSummary(constantAdjs(c.s, c.class)); len(got) != 0 {
			t.Errorf("%s: constantAdjs %q, want none", c.name, got)
		}
		if got := cpAdjSummary(pemAdjs(c.s, c.class)); len(got) != 0 {
			t.Errorf("%s: pemAdjs %q, want none", c.name, got)
		}
		if r := Rank(c.s); r.Outcome != "" {
			t.Errorf("%s: Rank outcome %q (%q)", c.name, r.Outcome, r.Why)
		}
	}
}

// TestCpGitHubTruncation: R12h judges only whole tokens.
func TestCpGitHubTruncation(t *testing.T) {
	bad := "ghp_" + cpTestGHBody + "3uamqR"
	cases := []struct {
		name string
		line string
		want []string
	}{
		{"no context", "", []string{"noise:invalid GitHub token checksum"}},
		{"line ends after the value", `GITHUB_TOKEN="` + bad + `"`, []string{"noise:invalid GitHub token checksum"}},
		{"value at the end of the line", "token: " + bad, []string{"noise:invalid GitHub token checksum"}},
		{"value followed by more token chars", "token: " + bad + "Q7mZ", nil},
		{"value followed by an underscore", "token: " + bad + "_old", nil},
		{"second occurrence continues", bad + " " + bad + "Q7", nil},
		{"value not on the line", "token: elsewhere", []string{"noise:invalid GitHub token checksum"}},
	}
	for _, c := range cases {
		s := Signals{Rule: "github-pat", Secret: bad}
		if c.line != "" {
			s.Ctx = &locctx.Ctx{Kind: "text", Literal: true, Line: c.line}
		}
		if got := cpAdjSummary(constantAdjs(s, ClassSpecific)); !cpSame(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	// ghr_ is only judged at its full 76-char length.
	if cpReGitHubToken.MatchString("ghr_" + cpTestGHBody + "3uamqR") {
		t.Error("36-char ghr_ judged as a whole token")
	}
	for _, p := range []string{"ghp_", "gho_", "ghu_", "ghs_"} {
		if !cpReGitHubToken.MatchString(p + cpTestGHBody + "3uamqR") {
			t.Errorf("%s 36-char token not judged", p)
		}
	}
}

// TestCpConstantsRobust: odd inputs never panic.
func TestCpConstantsRobust(t *testing.T) {
	huge := strings.Repeat("Q7mZpL2xVb9KtR4n", 1<<16) // 1 MiB of base64 alphabet
	values := []string{
		"", " ", `"`, `""`, "'", "`", "_", "ghp_", "ghr_", "AKIA", "AQIAA", "AQIAA=", "====", "A", "AQ==",
		"AQIAAA!!", "AQIAAA" + "\xff\xfe", "ghp_" + strings.Repeat("é", 36), "日本語のトークン", "\x00\x00\x00",
		huge, "AQIAAA" + huge, "ghp_" + huge, `"` + huge + `"`,
	}
	ctxs := []*locctx.Ctx{nil, {}, {Kind: "text", Literal: true, Line: "x"}, {Armor: "PGP PUBLIC KEY BLOCK", Line: huge}}
	for _, v := range values {
		for _, ctx := range ctxs {
			for _, rule := range []string{"generic-api-key", "aws-access-token", "Github", "private-key"} {
				for _, class := range []string{ClassGeneric, ClassKeyword, ClassSpecific} {
					s := Signals{Rule: rule, Secret: v, Match: v, File: ".vs/x/config/applicationhost.config", Ctx: ctx}
					_ = constantAdjs(s, class)
					_ = pemAdjs(s, class)
				}
			}
		}
		_ = PEMGroupKey(v)
	}
}
