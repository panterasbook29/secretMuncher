package report

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/locctx"
)

// cpTestB64Lines returns n deterministic synthetic base64 lines of 64 chars.
func cpTestB64Lines(seed string, n int) []string {
	var raw []byte
	h := sha256.Sum256([]byte(seed))
	for len(raw) < n*48 {
		raw = append(raw, h[:]...)
		h = sha256.Sum256(h[:])
	}
	enc := base64.StdEncoding.EncodeToString(raw[:n*48])
	lines := make([]string, n)
	for i := range lines {
		lines[i] = enc[i*64 : (i+1)*64]
	}
	return lines
}

func cpTestPEM(label string, lines []string, sep string) string {
	return "-----BEGIN " + label + "-----" + sep + strings.Join(lines, sep) + sep + "-----END " + label + "-----"
}

func cpWantGroupKey(lines []string) string {
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	return "pem:" + hex.EncodeToString(sum[:])
}

func TestCpPEMGroupKey(t *testing.T) {
	body := cpTestB64Lines("cp-key-1", 3)
	want := cpWantGroupKey(body)
	pemFile := cpTestPEM("RSA PRIVATE KEY", body, "\n") + "\n"

	// The same key in other encodings.
	jsonString := `{"private_key": "` + cpTestPEM("RSA PRIVATE KEY", body, `\n`) + `\n"}`
	crlf := cpTestPEM("RSA PRIVATE KEY", body, "\r\n")
	escapedCRLF := cpTestPEM("RSA PRIVATE KEY", body, `\r\n`)
	flattened := cpTestPEM("RSA PRIVATE KEY", body, " ")
	indented := cpTestPEM("RSA PRIVATE KEY", body, "\n\t    ")
	encrypted := "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,3C9A1F0E7B2D4C6A8E5F1B3D7A9C2E4F\n\n" +
		strings.Join(body, "\n") + "\n-----END RSA PRIVATE KEY-----"
	encryptedFlat := "-----BEGIN RSA PRIVATE KEY----- Proc-Type: 4,ENCRYPTED DEK-Info: AES-128-CBC,3C9A1F0E7B2D4C6A8E5F1B3D7A9C2E4F " +
		strings.Join(body, " ") + " -----END RSA PRIVATE KEY-----"
	pgp := "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: Synthetic 1.0 (Q7mZpL2xVb9KtR4nWc8Y)\nComment: https://keys.example.test/Q7mZpL2xVb9KtR4nWc8YhJ3s\n\n" +
		strings.Join(body, "\n") + "\n=Q7mZ\n-----END PGP PRIVATE KEY BLOCK-----"
	lower := strings.ToLower("-----BEGIN PRIVATE KEY-----") + "\n" + strings.Join(body, "\n") + "\n-----end private key-----"
	gitleaksMatch := "-----BEGIN OPENSSH PRIVATE KEY-----\n" + strings.Join(body, "\n") + "\n-----END OPENSSH PRIVATE KEY-----"

	for name, v := range map[string]string{
		"pem file": pemFile, "json string": jsonString, "crlf": crlf, "escaped crlf": escapedCRLF,
		"flattened": flattened, "indented": indented,
		"encrypted headers": encrypted, "encrypted flattened": encryptedFlat, "pgp armor": pgp,
		"lower-case markers": lower, "openssh": gitleaksMatch,
	} {
		if got := PEMGroupKey(v); got != want {
			t.Errorf("%s: group key %q, want %q", name, got, want)
		}
	}

	other := cpTestB64Lines("cp-key-2", 3)
	if PEMGroupKey(cpTestPEM("RSA PRIVATE KEY", other, "\n")) == want {
		t.Error("different keys share a group key")
	}
	// The first block with a body is the key.
	if got := PEMGroupKey("-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----\n" + pemFile); got != want {
		t.Errorf("second block: group key %q, want %q", got, want)
	}
	for name, v := range map[string]string{
		"markers only":    "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----",
		"short body":      cpTestPEM("PRIVATE KEY", []string{body[0][:40]}, "\n"),
		"elided body":     cpTestPEM("PRIVATE KEY", []string{body[0], body[1], "..."}, "\n"),
		"ellipsis char":   cpTestPEM("PRIVATE KEY", []string{body[0], body[1] + "…"}, "\n"),
		"public key":      cpTestPEM("PUBLIC KEY", body, "\n"),
		"certificate":     cpTestPEM("CERTIFICATE", body, "\n"),
		"not a pem":       "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1u",
		"empty":           "",
		"words only":      "the private key is stored in the vault",
		"header only":     "-----BEGIN EC PRIVATE KEY-----",
		"headers, no key": "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,3C9A1F0E7B2D4C6A8E5F1B3D7A9C2E4F3C9A1F0E7B2D4C6A8E5F1B3D7A9C2E4F\n-----END RSA PRIVATE KEY-----",
	} {
		if got := PEMGroupKey(v); got != "" {
			t.Errorf("%s: group key %q, want none", name, got)
		}
	}
}

func TestCpPEMAdjs(t *testing.T) {
	body := cpTestB64Lines("cp-key-3", 3)
	key := cpTestPEM("RSA PRIVATE KEY", body, "\n")
	// When a match ends at a BEGIN marker, the context capture reports whether
	// a key body follows in the blob (PEMAfterKey); the rescued key is its own finding.
	yes, no := true, false
	seed := func(host string) bool { return host == "seed-corp.test" || strings.HasSuffix(host, ".seed-corp.test") }
	markerTail := "-----BEGIN RSA PRIVATE KEY-----\" in line:\n\tparse(line)\n-----BEGIN RSA PRIVATE KEY-----"

	cases := []struct {
		name string
		s    Signals
		want []string
	}{
		// R9.
		{"key with a body", Signals{Rule: "private-key", Secret: key}, nil},
		{"markers without body", Signals{Rule: "private-key", Secret: "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----"}, []string{"noise:PEM markers without key body"}},
		{"truncated key in docs", Signals{Rule: "PrivateKey", Secret: cpTestPEM("PRIVATE KEY", []string{body[0], "..."}, "\n")}, []string{"noise:PEM markers without key body"}},
		{"match ends at BEGIN, key follows in blob", Signals{Rule: "private-key", Secret: "-----BEGIN PRIVATE KEY-----", Ctx: &locctx.Ctx{Kind: "text", PEMAfterKey: &yes}}, []string{"noise:PEM markers without key body"}},
		{"match ends at BEGIN, nothing follows", Signals{Rule: "private-key", Secret: markerTail, Ctx: &locctx.Ctx{Kind: "text", PEMAfterKey: &no}}, []string{"noise:PEM markers without key body"}},
		{"match ends at BEGIN, no blob", Signals{Rule: "private-key", Secret: "-----BEGIN PRIVATE KEY-----"}, []string{"-4:PEM markers without key body (unverified)"}},
		{"match ends at BEGIN, blob missing", Signals{Rule: "private-key", Secret: markerTail, Ctx: &locctx.Ctx{Kind: "missing"}}, []string{"-4:PEM markers without key body (unverified)"}},
		{"key then a trailing BEGIN", Signals{Rule: "private-key", Secret: key + "\n-----BEGIN RSA PRIVATE KEY-----"}, nil},
		{"no BEGIN marker at all", Signals{Rule: "PrivateKey", Secret: "x"}, nil},
		{"other rule with markers", Signals{Rule: "generic-api-key", Secret: "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----"}, nil},

		// R10.
		{"key generated by a sibling script", Signals{Rule: "private-key", Secret: key, Ctx: &locctx.Ctx{Kind: "text", Keygen: true}, SeedDomain: seed}, []string{"-3:key generated by sibling script"}},
		{"sibling cert names a seed domain", Signals{Rule: "private-key", Secret: key, Ctx: &locctx.Ctx{Kind: "text", Keygen: true, CertNames: []string{"cacert", "vpn.seed-corp.test"}}, SeedDomain: seed}, []string{"+2:cert names a company domain"}},
		{"wildcard SAN under a seed domain", Signals{Rule: "PrivateKey", Secret: key, Ctx: &locctx.Ctx{Kind: "text", Keygen: true, CertNames: []string{"*.Seed-Corp.test."}}, SeedDomain: seed}, []string{"+2:cert names a company domain"}},
		{"sibling cert names other domains", Signals{Rule: "private-key", Secret: key, Ctx: &locctx.Ctx{Kind: "text", Keygen: true, CertNames: []string{"cacert", "server", "lab.other-corp.test"}}, SeedDomain: seed}, []string{"-3:key generated by sibling script"}},
		{"no seed function", Signals{Rule: "private-key", Secret: key, Ctx: &locctx.Ctx{Kind: "text", Keygen: true, CertNames: []string{"vpn.seed-corp.test"}}}, []string{"-3:key generated by sibling script"}},
		{"cert without keygen script", Signals{Rule: "private-key", Secret: key, Ctx: &locctx.Ctx{Kind: "text", CertNames: []string{"vpn.seed-corp.test"}}, SeedDomain: seed}, nil},
		{"keygen on markers only", Signals{Rule: "private-key", Secret: "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----", Ctx: &locctx.Ctx{Kind: "text", Keygen: true}}, []string{"noise:PEM markers without key body", "-3:key generated by sibling script"}},
	}
	for _, c := range cases {
		got := cpAdjSummary(pemAdjs(c.s, ClassSpecific))
		if !cpSame(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// TestCpKeygenNeverNoise: the keygen demotion never hides a real key.
func TestCpKeygenNeverNoise(t *testing.T) {
	key := cpTestPEM("RSA PRIVATE KEY", cpTestB64Lines("cp-key-5", 25), "\n")
	r := Rank(Signals{Rule: "private-key", Scanner: "gitleaks", Secret: key, File: "pki/ca.key", Ctx: &locctx.Ctx{Kind: "text", Keygen: true}})
	if r.Outcome != "" {
		t.Errorf("keygen key: outcome %q (%q)", r.Outcome, r.Why)
	}
	found := false
	for _, why := range r.Reasons {
		found = found || why == "key generated by sibling script"
	}
	if !found {
		t.Errorf("keygen key: reasons %v lack the keygen demotion", r.Reasons)
	}
}

// TestCpPEMHeaders: armor headers are never body, and an ellipsis inside a
// header does not make a real key elided.
func TestCpPEMHeaders(t *testing.T) {
	body := cpTestB64Lines("cp-key-6", 3)
	want := cpWantGroupKey(body)
	for name, v := range map[string]string{
		"pgp comment with an ellipsis": "-----BEGIN PGP PRIVATE KEY BLOCK-----\nComment: exported by keytool ... see notes\n\n" +
			strings.Join(body, "\n") + "\n=Q7mZ\n-----END PGP PRIVATE KEY BLOCK-----",
		"headers without a space after the colon": "-----BEGIN RSA PRIVATE KEY-----\nProc-Type:4,ENCRYPTED\nDEK-Info:AES-256-CBC,3C9A1F0E7B2D4C6A8E5F1B3D7A9C2E4F\n\n" +
			strings.Join(body, "\n") + "\n-----END RSA PRIVATE KEY-----",
		"empty comment header":  "-----BEGIN PGP PRIVATE KEY BLOCK-----\nComment:\n\n" + strings.Join(body, "\n") + "\n-----END PGP PRIVATE KEY BLOCK-----",
		"trufflehog-normalised": "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Join(body, "\n") + "\n-----END RSA PRIVATE KEY-----\n",
	} {
		if got := PEMGroupKey(v); got != want {
			t.Errorf("%s: group key %q, want %q", name, got, want)
		}
		if got := cpAdjSummary(pemAdjs(Signals{Rule: "PrivateKey", Secret: v}, ClassSpecific)); len(got) != 0 {
			t.Errorf("%s: pemAdjs %q, want none", name, got)
		}
	}
	// A block stops at the next BEGIN: a stray partial line before it is not
	// part of the next key.
	stray := "-----BEGIN RSA PRIVATE KEY-----\n" + body[0][:32] + "\n" + cpTestPEM("RSA PRIVATE KEY", body, "\n")
	if got := PEMGroupKey(stray); got != want {
		t.Errorf("stray line before a key: group key %q, want %q", got, want)
	}
	// An elided body line is still elided.
	elided := "-----BEGIN RSA PRIVATE KEY-----\n" + body[0] + "\n" + body[1] + "\n" + body[2][:20] + "...\n-----END RSA PRIVATE KEY-----"
	if got := PEMGroupKey(elided); got != "" {
		t.Errorf("elided body: group key %q", got)
	}
}

// TestCpPEMTruePositives: real-shaped keys are never noise or demoted by R9.
func TestCpPEMTruePositives(t *testing.T) {
	lines := cpTestB64Lines("cp-key-7", 25)
	ed := cpTestB64Lines("cp-key-ed", 1) // 64 chars: the smallest real key (Ed25519 PKCS#8)
	for name, v := range map[string]string{
		"rsa":                     cpTestPEM("RSA PRIVATE KEY", lines, "\n"),
		"pkcs8 ed25519":           cpTestPEM("PRIVATE KEY", ed, "\n"),
		"encrypted pkcs8":         cpTestPEM("ENCRYPTED PRIVATE KEY", lines, "\n"),
		"openssh":                 cpTestPEM("OPENSSH PRIVATE KEY", lines, "\n"),
		"ec in yaml block scalar": "tls_key: |\n  " + cpTestPEM("EC PRIVATE KEY", lines[:3], "\n  "),
		"json escaped":            `{"key":"` + cpTestPEM("PRIVATE KEY", lines, `\n`) + `"}`,
		"elided example then key": "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----\n" + cpTestPEM("RSA PRIVATE KEY", lines, "\n"),
		"unicode comment":         "-----BEGIN PGP PRIVATE KEY BLOCK-----\nComment: clé privée ✓\n\n" + strings.Join(lines, "\n") + "\n-----END PGP PRIVATE KEY BLOCK-----",
	} {
		s := Signals{Rule: "private-key", Scanner: "gitleaks", Secret: v, File: "deploy/server.key"}
		if got := cpAdjSummary(pemAdjs(s, ClassSpecific)); len(got) != 0 {
			t.Errorf("%s: pemAdjs %q, want none", name, got)
		}
		if PEMGroupKey(v) == "" {
			t.Errorf("%s: no group key", name)
		}
		if r := Rank(s); r.Outcome != "" {
			t.Errorf("%s: Rank outcome %q (%q)", name, r.Outcome, r.Why)
		}
	}
}

// TestCpPEMRobust: odd inputs never panic, and many markers stay linear.
func TestCpPEMRobust(t *testing.T) {
	many := strings.Repeat("-----BEGIN RSA PRIVATE KEY-----\n", 40000) // ~1.3 MB, no END
	manyEnd := strings.Repeat("-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n", 20000)
	huge := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("Q7mZpL2xVb9KtR4n", 1<<16) + "\n-----END PRIVATE KEY-----"
	values := []string{
		"", "-----", "-----BEGIN", "-----BEGIN PRIVATE KEY", "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY----------END PRIVATE KEY-----", `\`, `\n\r\t`, "\r\n\r\n", "private key",
		"-----BEGIN PRIVATE KEY-----\n\xff\xfe\x00\n-----END PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\n日本語\n-----END PRIVATE KEY-----",
		many, manyEnd, huge,
	}
	start := time.Now()
	for _, v := range values {
		for _, ctx := range []*locctx.Ctx{nil, {}, {Keygen: true, CertNames: []string{"", ".", "*.", "x"}}} {
			for _, seed := range []func(string) bool{nil, func(string) bool { return true }} {
				_ = pemAdjs(Signals{Rule: "private-key", Secret: v, Ctx: ctx, SeedDomain: seed}, ClassSpecific)
			}
		}
		_ = PEMGroupKey(v)
	}
	if PEMGroupKey(huge) == "" {
		t.Error("huge key: no group key")
	}
	if got := cpAdjSummary(pemAdjs(Signals{Rule: "private-key", Secret: many}, ClassSpecific)); !cpSame(got, []string{"-4:PEM markers without key body (unverified)"}) {
		t.Errorf("many BEGIN markers: %q", got)
	}
	limit := 20 * time.Second
	if raceDetector {
		limit *= 10
	}
	if d := time.Since(start); d > limit {
		t.Errorf("PEM parsing took %v: not linear", d)
	}
}

// A one-line key whose base64 body has no '+', '/' or '=' (about a quarter of
// Ed25519 keys): the BEGIN marker must not run across "-----" into the body
// and leave an empty block (synthetic value).
func TestPEMFlattenedAlnumBody(t *testing.T) {
	body := "MC4CAQAwBQYDK2VwBCIEIQ7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uQ7mZpL2xVb9"
	if len(body) != 64 {
		t.Fatalf("body length %d", len(body))
	}
	v := "-----BEGIN PRIVATE KEY----- " + body + " -----END PRIVATE KEY-----"
	r := Rank(Signals{Rule: "private-key", Scanner: "gitleaks", Secret: v, File: ".env", Scope: "company", Affiliated: true, InHead: true, Scanners: 1})
	if excluded(r.Outcome) {
		t.Fatalf("real one-line key hidden: %s (%s)", r.Outcome, r.Why)
	}
	if PEMGroupKey(v) == "" {
		t.Error("no group key for a one-line key")
	}
}
