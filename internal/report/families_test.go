package report

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
	"github.com/panterasbook29/secretMuncher/internal/weblink"
)

const (
	testSHA  = "0123456789abcdef0123456789abcdef01234567"
	testSHA2 = "89abcdef0123456789abcdef0123456789abcdef"
)

func TestScannerFamily(t *testing.T) {
	cases := []struct{ scanner, rule, want string }{
		{"gitleaks", "github-pat", FamilyGitleaks},
		{"kingfisher", "github-pat", FamilyGitleaks},             // betterleaks prefix stripped by the wrapper
		{"kingfisher", "betterleaks.github-pat", FamilyGitleaks}, // and not stripped
		{"kingfisher", "kingfisher.connection-string.password.unquoted", FamilyKingfisher},
		{"kingfisher", "veles.secrets/codecommitcredentials", FamilyKingfisher},
		{"trufflehog", "Github", FamilyTrufflehog},
		{"trufflehog", "kingfisher.x", FamilyTrufflehog},
	}
	for _, c := range cases {
		if got := ScannerFamily(c.scanner, c.rule); got != c.want {
			t.Errorf("ScannerFamily(%s, %s) = %s, want %s", c.scanner, c.rule, got, c.want)
		}
	}
	if CanonRule("betterleaks.private-key") != "private-key" || CanonRule("kingfisher.x") != "kingfisher.x" || CanonRule("PrivateKey") != "PrivateKey" {
		t.Error("CanonRule must strip only the betterleaks prefix")
	}
}

// TestWikiSuffixShared: weblink cannot import collectors, so it keeps its own
// copy of the wiki key suffix.
func TestWikiSuffixShared(t *testing.T) {
	if weblink.WikiSuffix != collectors.WikiSuffix {
		t.Fatalf("weblink.WikiSuffix %q != collectors.WikiSuffix %q", weblink.WikiSuffix, collectors.WikiSuffix)
	}
}

// testStore is a run database with one company GitHub repo, one npm package
// and one Actions-log repo.
func testStore(t *testing.T) (*store.Store, map[string]int64) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "run.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ids := map[string]int64{}
	add := func(name, platform, key, label string, data map[string]any) {
		id, _, err := st.UpsertEntity("repo", platform, key, label, data, 0)
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	add("gh", "github", "acme/widgets", "Acme/Widgets", map[string]any{"scope": collectors.ScopeCompany})
	add("npm", "npm", "demo-widget", "demo-widget", map[string]any{"scope": collectors.ScopeCompany, "artifact": "npm",
		"commits": map[string]any{testSHA: map[string]any{"v": "1.1.0"}}})
	add("gha", "gha", "acme/widgets", "acme/widgets (Actions)", map[string]any{"scope": collectors.ScopeCompany, "artifact": "gha",
		"commits": map[string]any{testSHA: map[string]any{"run_id": 4242, "attempt": 1, "jobs": map[string]any{"build": 77}}}})
	return st, ids
}

func addFinding(t *testing.T, st *store.Store, repo int64, scanner, rule, secret, file string, line int) {
	t.Helper()
	f := store.Finding{RepoID: repo, Scanner: scanner, Rule: rule, SecretHash: scan.Hash(secret), Secret: secret,
		File: file, Commit: testSHA, Line: line, Email: "dev@unrelated.test", Date: "2024-01-02T03:04:05Z", OnBranch: 1, InHead: 1}
	if _, err := st.AddFinding(f); err != nil {
		t.Fatal(err)
	}
}

func secretByRedacted(t *testing.T, secrets []Secret, secret string) Secret {
	t.Helper()
	for _, s := range secrets {
		if s.Hash == scan.Hash(secret) {
			return s
		}
	}
	t.Fatalf("no secret group for %s", scan.Redact(secret))
	return Secret{}
}

// TestBothScannersCountsFamilies: gitleaks and Kingfisher's betterleaks copy
// of the same rule agreeing is one family; Kingfisher's own rule plus
// TruffleHog is two; gitleaks plus TruffleHog stays two.
func TestBothScannersCountsFamilies(t *testing.T) {
	st, ids := testStore(t)
	same := "synthetic-same-family-value-1"
	addFinding(t, st, ids["gh"], "gitleaks", "github-pat", same, "deploy/env.sh", 3)
	addFinding(t, st, ids["gh"], "kingfisher", "github-pat", same, "deploy/env.sh", 3)
	prefixed := "synthetic-same-family-value-2"
	addFinding(t, st, ids["gh"], "gitleaks", "github-pat", prefixed, "deploy/a.sh", 3)
	addFinding(t, st, ids["gh"], "kingfisher", "betterleaks.github-pat", prefixed, "deploy/a.sh", 3)
	two := "synthetic-two-family-value-3"
	addFinding(t, st, ids["gh"], "kingfisher", "kingfisher.acme-token", two, "deploy/b.sh", 3)
	addFinding(t, st, ids["gh"], "trufflehog", "AcmeToken", two, "deploy/b.sh", 3)
	classic := "synthetic-two-family-value-4"
	addFinding(t, st, ids["gh"], "gitleaks", "github-pat", classic, "deploy/c.sh", 3)
	addFinding(t, st, ids["gh"], "trufflehog", "Github", classic, "deploy/c.sh", 3)

	secrets, _, err := buildSecrets(st, rankOpts{})
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]bool{same: false, prefixed: false, two: true, classic: true} {
		s := secretByRedacted(t, secrets, v)
		if len(s.Scanners) != 2 {
			t.Errorf("%s: scanners %v, want both listed", scan.Redact(v), s.Scanners)
		}
		for _, l := range s.Locations {
			if got := slices.Contains(l.Reasons, "both scanners"); got != want {
				t.Errorf("%s via %s/%s: both scanners = %v, want %v (%v)", scan.Redact(v), l.Scanner, l.Rule, got, want, l.Reasons)
			}
		}
	}
}

// TestKeywordAssignedFamilies: a keyword detector counts as assigned when
// another family agrees, never when only its own family repeats it.
func TestKeywordAssignedFamilies(t *testing.T) {
	sig := Signals{Rule: "Miro", Scanner: "trufflehog", Secret: "x", File: "a.txt", Scanners: 1}
	if keywordAssigned(sig) {
		t.Fatal("one family must not count as assigned without context")
	}
	sig.Scanners = 2
	if !keywordAssigned(sig) {
		t.Fatal("two families count as assigned")
	}
}

// TestPrefixedRuleHitsTables: an unstripped betterleaks id reaches the
// gitleaks-keyed tables (PEM grouping, generic class, live rules).
func TestPrefixedRuleHitsTables(t *testing.T) {
	if c := Rank(Signals{Rule: "betterleaks.generic-api-key", Scanner: "kingfisher", Secret: "s3cr3tV4lue9", File: "app.py"}).Class; c != ClassGeneric {
		t.Errorf("betterleaks.generic-api-key class %s, want generic", c)
	}
	if !isLive(Signals{Rule: CanonRule("betterleaks.aws-access-token")}) {
		t.Error("betterleaks.aws-access-token is a live rule after the strip")
	}
}

// TestLocationLinksAndVersion: URL, URLExact, Version and Signals.Source come
// from weblink and the repo's data.artifact.
func TestLocationLinksAndVersion(t *testing.T) {
	st, ids := testStore(t)
	addFinding(t, st, ids["gh"], "gitleaks", "slack-bot-token", "synthetic-git-value-5", "conf/app.env", 4)
	addFinding(t, st, ids["gh"], "gitleaks", "slack-bot-token", "synthetic-md-value-6", "README.md", 4)
	addFinding(t, st, ids["npm"], "gitleaks", "slack-bot-token", "synthetic-npm-value-7", "dist/app.js", 9)
	addFinding(t, st, ids["gha"], "gitleaks", "slack-bot-token", "synthetic-gha-value-8", "deploy.yml/build.txt", 12)
	secrets, _, err := buildSecrets(st, rankOpts{})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		secret, url, version string
		exact                bool
	}{
		{"synthetic-git-value-5", "https://github.com/Acme/Widgets/blob/" + testSHA + "/conf/app.env#L4", "", true},
		{"synthetic-md-value-6", "https://github.com/Acme/Widgets/blob/" + testSHA + "/README.md#L4", "", false},
		{"synthetic-npm-value-7", "https://www.npmjs.com/package/demo-widget/v/1.1.0?activeTab=code", "1.1.0", false},
		{"synthetic-gha-value-8", "https://github.com/acme/widgets/actions/runs/4242/job/77", "run 4242", false},
	}
	for _, c := range cases {
		l := secretByRedacted(t, secrets, c.secret).Locations[0]
		if l.URL != c.url || l.URLExact != c.exact || l.Version != c.version {
			t.Errorf("%s: url %q exact %v version %q; want %q %v %q", scan.Redact(c.secret), l.URL, l.URLExact, l.Version, c.url, c.exact, c.version)
		}
	}
	rep := &Report{Secrets: secrets}
	path := filepath.Join(t.TempDir(), "findings.csv")
	if err := WriteFindingsCSV(path, rep); err != nil {
		t.Fatal(err)
	}
	fh, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	rows, err := csv.NewReader(fh).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	if col["version"] != col["commit"]+1 || col["url_exact"] != col["url"]+1 {
		t.Fatalf("version must follow commit and url_exact follow url: %v", rows[0])
	}
	found := false
	for _, r := range rows[1:] {
		if strings.Contains(r[col["url"]], "npmjs.com") {
			found = true
			if r[col["version"]] != "1.1.0" || r[col["url_exact"]] != "false" {
				t.Errorf("npm row: version %q url_exact %q", r[col["version"]], r[col["url_exact"]])
			}
		}
	}
	if !found {
		t.Error("no npm row in findings.csv")
	}
}

// TestSignalsSource: buildSecrets sets Source from the repo's data.artifact
// ("git" for a real repo) and the canonical rule id.
func TestSignalsSource(t *testing.T) {
	st, ids := testStore(t)
	addFinding(t, st, ids["gh"], "kingfisher", "betterleaks.slack-bot-token", "synthetic-git-value-9", "a.env", 1)
	addFinding(t, st, ids["npm"], "gitleaks", "slack-bot-token", "synthetic-npm-value-10", "a.js", 1)
	addFinding(t, st, ids["gha"], "gitleaks", "slack-bot-token", "synthetic-gha-value-11", "ci.yml/build.txt", 1)
	got := map[string]Signals{}
	orig := rankLocation
	rankLocation = func(s Signals) Ranked {
		got[s.Secret] = s
		return orig(s)
	}
	defer func() { rankLocation = orig }()
	if _, _, err := buildSecrets(st, rankOpts{}); err != nil {
		t.Fatal(err)
	}
	for secret, want := range map[string]string{"synthetic-git-value-9": SourceGit, "synthetic-npm-value-10": "npm", "synthetic-gha-value-11": "gha"} {
		if s := got[secret]; s.Source != want {
			t.Errorf("%s: Source %q, want %q", scan.Redact(secret), s.Source, want)
		}
	}
	if r := got["synthetic-git-value-9"].Rule; r != "slack-bot-token" {
		t.Errorf("Signals.Rule %q, want the betterleaks prefix stripped", r)
	}
}
