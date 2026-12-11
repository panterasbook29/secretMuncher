package report

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Kingfisher rule ids after the scan package strips "betterleaks.", and the
// gitleaks or TruffleHog rule each must be treated like.
var kfTwins = map[string]string{
	"aws-access-token":        "AWS",
	"github-pat":              "Github",
	"github-fine-grained-pat": "github-fine-grained-pat",
	"gitlab-pat":              "gitlab-pat",
	"gcp-api-key":             "gcp-api-key",
	"gcp-gemini-api":          "GoogleGeminiAPIKey",
	"private-key":             "PrivateKey",
}

func TestKingfisherLiveRules(t *testing.T) {
	for kf, twin := range kfTwins {
		// A value no live-format pattern matches: only the rule decides.
		s := Signals{Rule: kf, Scanner: "kingfisher", Secret: "q7Wz0pLm3Xc9Vb2Nr5Tk8Hs1"}
		if !isLive(s) || isLive(s) != isLive(Signals{Rule: twin, Scanner: "trufflehog", Secret: s.Secret}) {
			t.Errorf("%s: isLive %v, twin %s %v", kf, isLive(s), twin, isLive(Signals{Rule: twin, Secret: s.Secret}))
		}
		if DetectorClass(kf, "kingfisher", s.Secret) != ClassSpecific {
			t.Errorf("%s: class %s", kf, DetectorClass(kf, "kingfisher", s.Secret))
		}
	}
	if !cpArmorExempt["private-key"] || !genericRule("generic-api-key") {
		t.Error("stripped private-key and generic-api-key must hit the gitleaks tables")
	}
	// Ids Kingfisher keeps whole are never live by rule.
	if isLive(Signals{Rule: "kingfisher.exa-api-key", Scanner: "kingfisher", Secret: "q7Wz0pLm3Xc9Vb2Nr5Tk8Hs1"}) {
		t.Error("kingfisher.* id treated as live")
	}
}

// TestKingfisherMergesWithGitleaks: the same value found by gitleaks and by
// Kingfisher's betterleaks twin is one secret listing both tools.
func TestKingfisherMergesWithGitleaks(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "run.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	rid, _, err := st.UpsertEntity(collectors.KRepo, "github", "acme/app", "acme/app", map[string]any{"scope": collectors.ScopeCompany, "mirror": "full"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	const tok = "ghp_u8jzPde0IgxLd6GncfBAepfJBd0Kh8oOOL8d" // synthetic
	pemKey := cpTestPEM("PRIVATE KEY", cpTestB64Lines("kf-merge", 4), "\n")
	commit := strings.Repeat("a", 40)
	add := func(scanner, rule, secret, extra string) {
		t.Helper()
		if _, err := st.AddFinding(store.Finding{RepoID: rid, Scanner: scanner, Rule: rule, SecretHash: scan.Hash(secret), Secret: secret,
			File: "config.env", Commit: commit, Line: 2, OnBranch: 1, InHead: 1, Extra: extra}); err != nil {
			t.Fatal(err)
		}
	}
	add("gitleaks", "github-pat", tok, "")
	add("kingfisher", "github-pat", tok, `{"decoder":"","kf_rule":"betterleaks.github-pat","raw_v2":""}`)
	add("gitleaks", "private-key", pemKey, "")
	// Kingfisher's snippet of the same key with a trailing newline: grouped by the PEM body.
	add("kingfisher", "private-key", pemKey+"\n", `{"decoder":"","kf_rule":"betterleaks.private-key","raw_v2":""}`)

	secrets, _, err := buildSecrets(st, rankOpts{Seed: func(string) bool { return false }})
	if err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 2 {
		t.Fatalf("%d secrets, want 2", len(secrets))
	}
	for _, s := range secrets {
		slices.Sort(s.Scanners)
		if strings.Join(s.Scanners, ",") != "gitleaks,kingfisher" || len(s.Locations) != 2 || len(s.Rules) != 1 {
			t.Errorf("%s: scanners %v rules %v locations %d", s.Redacted, s.Scanners, s.Rules, len(s.Locations))
		}
	}
}
