package collectors

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Synthetic tokens shaped like GitHub PATs (36 random chars after the
// prefix). None is real.
const (
	kfTokArchive = "ghp_u8jzPde0IgxLd6GncfBAepfJBd0Kh8oOOL8d"
	kfTokBang    = "ghp_KLzdocJ2isAjIhKtJ0RlgLKOmxgJTeKdNnFR"
	kfTokGone    = "ghp_IBXuDL7DxtpYlSXpfKtHF4vUCsMehGAkWvj7"
	kfTokPR      = "ghp_FAc9QeWJKY40uvSwMFLZDe1f8rESQedUStPK"
	kfTokBlob    = "ghp_R0CsTy4Qwb8DwkNhFdnXsiVpzz63FfkCzJr4"
	kfTokCtl     = "ghp_i0B3JrTAwR4y9ojfljoQoaF1LlqsajAIxNKu"
	kfTokAlien   = "ghp_8iS2G8NPRVdD53X83RZJzzzzgEOzdmenCkhv"
)

const (
	aliceDate = "2024-01-01T10:00:00+02:00"
	bobDate   = "2024-02-01T10:00:00Z"
)

// kfRepo is a fixture mirror with commits the fake report can point at.
type kfRepo struct {
	e                store.Entity
	dir, abs         string
	c1, c2, c3, pr   string
	dangling, absent string
}

func commitAt(t *testing.T, dir, name, email, date, msg string, files map[string][]byte) string {
	t.Helper()
	for f, b := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
		git(t, dir, nil, "add", "--", f)
	}
	git(t, dir, []string{"GIT_AUTHOR_NAME=" + name, "GIT_AUTHOR_EMAIL=" + email, "GIT_AUTHOR_DATE=" + date,
		"GIT_COMMITTER_NAME=" + name, "GIT_COMMITTER_EMAIL=" + email, "GIT_COMMITTER_DATE=" + date}, "commit", "-qm", msg)
	return revParse(t, dir, "HEAD")
}

func revParse(t *testing.T, dir, rev string) string {
	t.Helper()
	b, err := exec.Command("git", "-C", dir, "rev-parse", rev).Output()
	if err != nil {
		t.Fatalf("rev-parse %s: %v", rev, err)
	}
	return strings.TrimSpace(string(b))
}

// newKFRepo builds a source repo, mirrors it bare under the run, adds a
// dangling blob, and registers it as a repo entity with the given scope.
func newKFRepo(t *testing.T, env *engine.Env, key, scope string) kfRepo {
	t.Helper()
	src := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, src, nil, "init", "-q", "-b", "main")
	var r kfRepo
	r.c1 = commitAt(t, src, "Alice Tester", "Alice@Example.com", aliceDate, "c1", map[string][]byte{
		"config.env": []byte("APP=demo\nGITHUB_TOKEN=" + fakeToken + "\n"), "README.md": []byte("x\n")})
	r.c2 = commitAt(t, src, "Bob Builder", "bob@example.org", bobDate, "c2", map[string][]byte{
		"bundle.zip": zipOf(t, "inner/t.env", "TOKEN="+kfTokArchive+"\n"), "a!b.txt": []byte("t=" + kfTokBang + "\n")})
	r.c3 = commitAt(t, src, "Bob Builder", "bob@example.org", bobDate, "c3", map[string][]byte{
		"config.env": []byte("APP=demo\nGITHUB_TOKEN=${GITHUB_TOKEN}\n")})
	git(t, src, nil, "checkout", "-qb", "feature")
	r.pr = commitAt(t, src, "Carol PR", "carol@example.net", bobDate, "pr", map[string][]byte{"pr.sh": []byte("export GH_PAT=" + kfTokPR + "\n")})
	git(t, src, nil, "update-ref", "refs/pull/2/head", "HEAD")
	git(t, src, nil, "checkout", "-q", "main")
	git(t, src, nil, "branch", "-qD", "feature")

	r.dir = mustMirrorPath(t, env, "github", key)
	if err := os.MkdirAll(filepath.Dir(r.dir), 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, "", nil, "clone", "-q", "--mirror", src, r.dir)
	cmd := exec.Command("git", "-C", r.dir, "hash-object", "-w", "--stdin")
	cmd.Stdin = strings.NewReader("TOKEN=" + kfTokBlob + "\n")
	b, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	r.dangling = strings.TrimSpace(string(b))
	r.absent = strings.Repeat("f", 40)
	if r.abs, err = filepath.EvalSymlinks(r.dir); err != nil {
		t.Fatal(err)
	}
	id, _, err := env.Store.UpsertEntity(KRepo, "github", key, key, map[string]any{
		"scope": scope, "mirror": "full", "mirror_path": r.dir}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if r.e, err = env.Store.Entity(id); err != nil {
		t.Fatal(err)
	}
	return r
}

// kfReportLine builds one finding line as Kingfisher 2.22.0 writes it. An
// empty commit means no git_metadata (an unreferenced blob or a control file).
func kfReportLine(t *testing.T, rule, snippet, path, commit string, line int) string {
	t.Helper()
	f := map[string]any{
		"snippet": snippet, "line": line, "path": path, "confidence": "medium", "fingerprint": "1234",
		"validation": map[string]any{"outcome": "not_attempted"},
	}
	if commit != "" {
		f["git_metadata"] = map[string]any{
			"commit": map[string]any{"id": commit, "date": "2024-01-01",
				"author": map[string]any{"name": "Name From Kingfisher", "email": "KF@EXAMPLE.INVALID"}},
			"file": map[string]any{"path": path},
		}
	}
	b, err := json.Marshal(map[string]any{"rule": map[string]any{"id": rule}, "finding": f})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func kfAudit(partial int) string {
	b, _ := json.Marshal(map[string]any{"audit": map[string]any{"summary": map[string]any{"scan_partial": partial, "scan_failed": 0}}})
	return string(b)
}

// fakeKF installs a stand-in Kingfisher binary. It records every argv, warms
// the rule cache when it is given the warm-up's empty dir, notes a scan that
// sees TruffleHog's alias branches (a lock failure), and otherwise writes
// report.jsonl with @REPO@ replaced by its target and exits with code.
type fakeKF struct{ dir string }

const fakeKFScript = `#!/bin/sh
out= cache= target=
for a in "$@"; do
  case "$a" in
  --output=*) out="${a#--output=}" ;;
  --rule-cache-dir=*) cache="${a#--rule-cache-dir=}" ;;
  esac
  target="$a"
done
printf '%s\n' "$*" >> "$FAKEKF_DIR/calls"
case "$target" in
*/empty)
  if [ -n "$cache" ] && [ ! -f "$FAKEKF_DIR/nocache" ]; then : > "$cache/rules.bin"; fi
  exit 0 ;;
esac
if [ -n "$(git --git-dir="$target" for-each-ref refs/heads/__secretmuncher_alias__/ 2>/dev/null)" ]; then
  echo collision >> "$FAKEKF_DIR/collision"
fi
sed "s#@REPO@#$target#g" "$FAKEKF_DIR/report.jsonl" > "$out"
exit "$(cat "$FAKEKF_DIR/code")"
`

func newFakeKF(t *testing.T) fakeKF {
	t.Helper()
	d := t.TempDir()
	bin := filepath.Join(d, "kingfisher")
	if err := os.WriteFile(bin, []byte(fakeKFScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MUNCHER_KINGFISHER", bin)
	t.Setenv("FAKEKF_DIR", d)
	f := fakeKF{d}
	f.set(t, 200, kfAudit(0))
	return f
}

func (f fakeKF) set(t *testing.T, code int, lines ...string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, "report.jsonl"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "code"), []byte(strconv.Itoa(code)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f fakeKF) calls(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, "calls"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func (f fakeKF) scans(t *testing.T) (warm, scans []string) {
	for _, c := range f.calls(t) {
		switch {
		case c == "":
		case strings.HasSuffix(c, "/empty"):
			warm = append(warm, c)
		default:
			scans = append(scans, c)
		}
	}
	return warm, scans
}

func runKF(t *testing.T, env *engine.Env, e store.Entity) error {
	t.Helper()
	sc := Scanner{Tool: kfTool}
	return sc.Run(context.Background(), env, e, engine.NewOut(env, sc.Name(), e))
}

func extraOf(t *testing.T, f store.Finding) map[string]string {
	t.Helper()
	m := map[string]string{}
	if f.Extra != "" {
		if err := json.Unmarshal([]byte(f.Extra), &m); err != nil {
			t.Fatalf("extra %q: %v", f.Extra, err)
		}
	}
	return m
}

func bySecret(fs []store.Finding) map[string]store.Finding {
	m := map[string]store.Finding{}
	for _, f := range fs {
		m[f.Secret] = f
	}
	return m
}

func kfGitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	b, err := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(b))
}

func TestKingfisherRegistered(t *testing.T) {
	n := 0
	for _, c := range All() {
		if c.Name() == "scan_kingfisher" {
			n++
			if engine.SourceOf(c) != "kingfisher" || engine.IsActive(c) {
				t.Errorf("source %q active %v", engine.SourceOf(c), engine.IsActive(c))
			}
		}
	}
	if n != 1 {
		t.Fatalf("scan_kingfisher registered %d times", n)
	}
	if !strings.Contains(strings.Join(mirrorJobsFor(store.Entity{Kind: KRepo}), " "), "scan_kingfisher") {
		t.Error("mirrorJobsFor misses scan_kingfisher")
	}
}

func TestKingfisherAccepts(t *testing.T) {
	sc := Scanner{Tool: kfTool}
	repo := func(scope, mirror string, extra map[string]any) store.Entity {
		d := map[string]any{"scope": scope, "mirror": mirror}
		for k, v := range extra {
			d[k] = v
		}
		return store.Entity{Kind: KRepo, Platform: "github", Key: "o/r", Data: d}
	}
	cases := []struct {
		name string
		e    store.Entity
		want bool
	}{
		{"company", repo(ScopeCompany, "full", nil), true},
		{"employee", repo(ScopeEmployee, "full", nil), true},
		{"gist", repo(ScopeGist, "full", nil), true},
		{"wiki", repo(ScopeWiki, "full", nil), true},
		{"artifact", repo(ScopeCompany, "full", map[string]any{"artifact": "npm"}), true},
		{"work email", repo(ScopeWorkEmail, "full", nil), false},
		{"authors mirror", repo(ScopeCompany, "authors", nil), false},
		{"work email authors", repo(ScopeWorkEmail, "authors", nil), false},
		{"skipped", repo(ScopeCompany, "skipped", nil), false},
		{"stale", repo(ScopeEmployee, "stale", nil), false},
		{"not a repo", store.Entity{Kind: KAccount, Data: map[string]any{"mirror": "full"}}, false},
	}
	for _, c := range cases {
		if got := sc.Accepts(nil, c.e); got != c.want {
			t.Errorf("%s: Accepts = %v", c.name, got)
		}
	}
	// gitleaks still takes work-email repos (author-limited).
	if !(Scanner{Tool: "gitleaks"}).Accepts(nil, repo(ScopeWorkEmail, "full", nil)) {
		t.Error("gitleaks must keep work-email repos")
	}
}

// fullReport is every kind of line the collector must handle.
func fullReport(t *testing.T, r kfRepo) []string {
	return []string{
		kfReportLine(t, "betterleaks.github-pat", fakeToken, "config.env", r.c1, 2),
		kfReportLine(t, "betterleaks.github-pat", kfTokArchive, "bundle.zip!inner/t.env", r.c2, 1),
		kfReportLine(t, "betterleaks.github-pat", kfTokBang, "a!b.txt", r.c2, 1),
		kfReportLine(t, "betterleaks.github-pat", kfTokGone, "gone.txt", r.c1, 1),
		kfReportLine(t, "betterleaks.github-pat", kfTokPR, "pr.sh", r.pr, 1),
		kfReportLine(t, "betterleaks.github-pat", kfTokBlob, "@REPO@/objects/"+r.dangling[:2]+"/"+r.dangling[2:], "", 1),
		kfReportLine(t, "betterleaks.github-pat", kfTokCtl, "@REPO@/description", "", 1),
		kfReportLine(t, "kingfisher.exa-api-key", kfTokAlien, "x.txt", r.absent, 1),
		kfAudit(0),
	}
}

func TestKingfisherRunFixups(t *testing.T) {
	env := testEnv(t)
	fk := newFakeKF(t)
	r := newKFRepo(t, env, "acme/kf", ScopeCompany)
	fk.set(t, 200, fullReport(t, r)...)
	if err := runKF(t, env, r.e); err != nil {
		t.Fatal(err)
	}
	fs, err := env.Store.Findings(r.e.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := bySecret(fs)
	if len(fs) != 7 {
		t.Fatalf("%d findings, want 7 (control file dropped): %v", len(fs), got)
	}
	if _, ok := got[kfTokCtl]; ok {
		t.Error("control file finding kept")
	}

	// Plain file: author date and identity from the commit, blob id, location.
	f := got[fakeToken]
	x := extraOf(t, f)
	if f.Rule != "github-pat" || f.Scanner != "kingfisher" || x[scan.MetaKFRule] != "betterleaks.github-pat" {
		t.Errorf("rule %q scanner %q kf_rule %q", f.Rule, f.Scanner, x[scan.MetaKFRule])
	}
	if f.Date != aliceDate || f.Author != "Alice Tester" || f.Email != "alice@example.com" {
		t.Errorf("identity = %q %q %q", f.Date, f.Author, f.Email)
	}
	if x[scan.MetaKFDate] != "" {
		t.Error("kf_date left on a resolved commit")
	}
	if x[metaBlob] != kfGitOut(t, r.dir, "rev-parse", r.c1+":config.env") {
		t.Errorf("blob = %q", x[metaBlob])
	}
	if f.OnBranch != 1 || f.InHead != 0 || f.Context == "" || f.Ctx == "" {
		t.Errorf("location: on_branch %d in_head %d context %q ctx %d bytes", f.OnBranch, f.InHead, f.Context, len(f.Ctx))
	}
	if b, err := os.ReadFile(f.Context); err != nil || !strings.Contains(string(b), ">     2  GITHUB_TOKEN="+fakeToken) {
		t.Errorf("context: %v\n%s", err, b)
	}

	// Archive member: the archive is the file, no context of its bytes, and
	// in_head from the archive's blob id (unchanged at HEAD).
	f = got[kfTokArchive]
	x = extraOf(t, f)
	if f.File != "bundle.zip" || x[scan.MetaKFMember] != "bundle.zip!inner/t.env" || f.Context != "" {
		t.Errorf("archive: file %q member %q context %q", f.File, x[scan.MetaKFMember], f.Context)
	}
	if x[metaBlob] != kfGitOut(t, r.dir, "rev-parse", r.c2+":bundle.zip") || f.InHead != 1 || f.OnBranch != 1 {
		t.Errorf("archive: blob %q in_head %d on_branch %d", x[metaBlob], f.InHead, f.OnBranch)
	}

	// A plain file named with "!": re-split against the commit tree.
	f = got[kfTokBang]
	x = extraOf(t, f)
	if f.File != "a!b.txt" || x[scan.MetaKFMember] != "" || x[metaBlob] == "" || f.InHead != 1 || f.Context == "" {
		t.Errorf("bang file: file %q member %q blob %q in_head %d context %q", f.File, x[scan.MetaKFMember], x[metaBlob], f.InHead, f.Context)
	}

	// A path that does not resolve at its commit: kept, located, no blob id.
	f = got[kfTokGone]
	if x = extraOf(t, f); f.File != "gone.txt" || x[metaBlob] != "" || f.Date != aliceDate || f.OnBranch != 1 || f.InHead != 0 {
		t.Errorf("unresolved path: %+v %v", f, x)
	}

	// PR-only commit.
	if f = got[kfTokPR]; f.OnBranch != 0 || f.Email != "carol@example.net" {
		t.Errorf("PR-only: on_branch %d email %q", f.OnBranch, f.Email)
	}

	// Dangling blob of a company repo: kept with its id.
	f = got[kfTokBlob]
	if x = extraOf(t, f); f.Commit != "" || f.File != "" || x[scan.MetaKFBlob] != r.dangling || f.Context != "" {
		t.Errorf("dangling: %+v %v", f, x)
	}

	// A commit the mirror does not have: Kingfisher's values stay, marked.
	f = got[kfTokAlien]
	if x = extraOf(t, f); f.Rule != "kingfisher.exa-api-key" || f.Date != "2024-01-01" || x[scan.MetaKFDate] != scan.KFDateCommitterDay {
		t.Errorf("absent commit: %+v %v", f, x)
	}

	// One warm-up, and the scan used the cache and the safety flags.
	warm, scans := fk.scans(t)
	if len(warm) != 1 || len(scans) != 1 {
		t.Fatalf("warm %d scans %d: %v", len(warm), len(scans), fk.calls(t))
	}
	for _, flag := range []string{"--no-validate", "--no-update-check", "--rule-cache-dir=" + filepath.Join(env.Run.Path, "work", "scan", "kingfisher-cache")} {
		if !strings.Contains(scans[0], flag) {
			t.Errorf("scan argv lacks %s: %s", flag, scans[0])
		}
	}
	gaps, _ := env.Store.Gaps()
	for _, g := range gaps {
		t.Errorf("unexpected gap: %+v", g)
	}

	// A rescan adds nothing and does not warm again.
	if err := runKF(t, env, r.e); err != nil {
		t.Fatal(err)
	}
	if again, _ := env.Store.Findings(r.e.ID); len(again) != len(fs) {
		t.Errorf("rescan: %d -> %d findings", len(fs), len(again))
	}
	if warm, _ := fk.scans(t); len(warm) != 1 {
		t.Errorf("warm-up ran %d times", len(warm))
	}
}

func TestKingfisherUnreferencedBlobsOutsideCompany(t *testing.T) {
	for _, scope := range []string{ScopeEmployee, ScopeGist, ScopeWiki} {
		env := testEnv(t)
		fk := newFakeKF(t)
		r := newKFRepo(t, env, "jdoe/kf", scope)
		fk.set(t, 200, fullReport(t, r)...)
		if err := runKF(t, env, r.e); err != nil {
			t.Fatal(err)
		}
		fs, _ := env.Store.Findings(r.e.ID)
		got := bySecret(fs)
		if _, ok := got[kfTokBlob]; ok {
			t.Errorf("%s: unreferenced blob kept", scope)
		}
		if _, ok := got[fakeToken]; !ok || len(fs) != 6 {
			t.Errorf("%s: %d findings", scope, len(fs))
		}
	}
}

func TestKingfisherPartialKeepsFindings(t *testing.T) {
	env := testEnv(t)
	fk := newFakeKF(t)
	r := newKFRepo(t, env, "acme/kf", ScopeCompany)
	fk.set(t, 200, kfReportLine(t, "betterleaks.github-pat", fakeToken, "config.env", r.c1, 2), kfAudit(1))
	if err := runKF(t, env, r.e); err != nil {
		t.Fatal(err)
	}
	if fs, _ := env.Store.Findings(r.e.ID); len(fs) != 1 || fs[0].Date != aliceDate {
		t.Fatalf("findings: %+v", fs)
	}
	gaps, _ := env.Store.Gaps()
	if len(gaps) != 1 || gaps[0].Collector != "scan_kingfisher" || !strings.Contains(gaps[0].Reason, "partial") {
		t.Errorf("gaps: %+v", gaps)
	}
}

func TestKingfisherValidatedStoresNothing(t *testing.T) {
	env := testEnv(t)
	fk := newFakeKF(t)
	r := newKFRepo(t, env, "acme/kf", ScopeCompany)
	fk.set(t, 205, kfReportLine(t, "betterleaks.github-pat", fakeToken, "config.env", r.c1, 2), kfAudit(0))
	err := runKF(t, env, r.e)
	if !errors.Is(err, scan.ErrValidated) {
		t.Fatalf("err = %v, want ErrValidated", err)
	}
	if strings.Contains(err.Error(), fakeToken) {
		t.Error("secret in error text")
	}
	if fs, _ := env.Store.Findings(r.e.ID); len(fs) != 0 {
		t.Errorf("%d findings stored", len(fs))
	}
}

func TestKingfisherRefusesPromisor(t *testing.T) {
	env := testEnv(t)
	fk := newFakeKF(t)
	r := newKFRepo(t, env, "acme/kf", ScopeCompany)
	git(t, r.dir, nil, "config", "remote.origin.promisor", "true")
	if err := runKF(t, env, r.e); !errors.Is(err, scan.ErrPartialClone) {
		t.Fatalf("err = %v, want ErrPartialClone", err)
	}
	if _, scans := fk.scans(t); len(scans) != 0 {
		t.Errorf("Kingfisher started on a partial clone: %v", scans)
	}
}

func TestKingfisherRefusesUnaccepted(t *testing.T) {
	env := testEnv(t)
	fk := newFakeKF(t)
	r := newKFRepo(t, env, "other/kf", ScopeWorkEmail)
	if err := runKF(t, env, r.e); err == nil {
		t.Fatal("Run scanned a work-email repo")
	}
	if _, scans := fk.scans(t); len(scans) != 0 {
		t.Errorf("Kingfisher started: %v", scans)
	}
}

func TestKingfisherWarmFailure(t *testing.T) {
	env := testEnv(t)
	fk := newFakeKF(t)
	if err := os.WriteFile(filepath.Join(fk.dir, "nocache"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a := newKFRepo(t, env, "acme/a", ScopeCompany)
	b := newKFRepo(t, env, "acme/b", ScopeCompany)
	for _, r := range []kfRepo{a, b} {
		if err := runKF(t, env, r.e); err != nil {
			t.Fatal(err)
		}
	}
	warm, scans := fk.scans(t)
	if len(warm) != 1 || len(scans) != 2 {
		t.Fatalf("warm %d scans %d", len(warm), len(scans))
	}
	for _, s := range scans {
		if strings.Contains(s, "--rule-cache-dir") {
			t.Errorf("scan uses a cache the warm-up did not write: %s", s)
		}
	}
	gaps, _ := env.Store.Gaps()
	if len(gaps) != 1 || gaps[0].Subject != "run:"+kfNoteCache || !strings.Contains(gaps[0].Reason, "no rule cache") {
		t.Errorf("gaps: %+v", gaps)
	}
}

func TestKingfisherSkippedNote(t *testing.T) {
	env := testEnv(t)
	newFakeKF(t)
	r := newKFRepo(t, env, "acme/kf", ScopeCompany)
	s := env.Store
	if _, _, err := s.UpsertEntity(KRepo, "github", "x/third", "x/third", map[string]any{"scope": ScopeWorkEmail, "mirror": "full"}, 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.UpsertEntity(KRepo, "github", "y/part", "y/part", map[string]any{"scope": ScopeWorkEmail, "mirror": "authors"}, 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.UpsertEntity(KRepo, "github", "z/none", "z/none", map[string]any{"scope": ScopeWorkEmail, "mirror": "skipped"}, 1); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := runKF(t, env, r.e); err != nil {
			t.Fatal(err)
		}
	}
	gaps, _ := s.Gaps()
	if len(gaps) != 1 || gaps[0].Subject != "run:"+kfNoteSkipped || !strings.HasPrefix(gaps[0].Reason, "2 work_email_commits repos and 0 partial") {
		t.Fatalf("gaps: %+v", gaps)
	}
	// The engine's per-job cleanup of a repo leaves the run-level note alone.
	if err := s.ClearJobGaps("scan_kingfisher", r.e.ID, r.e.Key); err != nil {
		t.Fatal(err)
	}
	if gaps, _ := s.Gaps(); len(gaps) != 1 {
		t.Errorf("note removed by job cleanup: %+v", gaps)
	}
}

func TestKingfisherNotConfigured(t *testing.T) {
	env := testEnv(t)
	t.Setenv("MUNCHER_KINGFISHER", "")
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	e := store.Entity{ID: 1, Kind: KRepo, Platform: "github", Key: "acme/x", Data: map[string]any{"scope": ScopeCompany, "mirror": "full"}}
	if err := runKF(t, env, e); !errors.Is(err, engine.ErrNotConfigured) {
		t.Fatalf("err = %v, want ErrNotConfigured", err)
	}
}

func TestFindingExtraMeta(t *testing.T) {
	if got := findingExtra(scan.Finding{}); got != "" {
		t.Errorf("empty: %q", got)
	}
	if got := findingExtra(scan.Finding{Decoder: "BASE64"}); got != `{"decoder":"BASE64","raw_v2":""}` {
		t.Errorf("trufflehog shape changed: %q", got)
	}
	got := findingExtra(scan.Finding{RawV2: "a:b", Meta: map[string]string{"kf_rule": "betterleaks.x", "raw_v2": "spoof"}})
	if got != `{"decoder":"","kf_rule":"betterleaks.x","raw_v2":"a:b"}` {
		t.Errorf("meta: %q", got)
	}
	if !archiveMember(`{"kf_member":"a.zip!b"}`) || archiveMember(`{"kf_blob":"ab"}`) || archiveMember(`{"raw_v2":"x\"kf_member\"y"}`) {
		t.Error("archiveMember")
	}
}

func TestSplitCandidates(t *testing.T) {
	got := splitCandidates("d!r/a.zip!in!ner.txt", "d!r/a.zip")
	want := []string{"d!r/a.zip!in!ner.txt", "d", "d!r/a.zip!in"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q", got)
	}
	if splitCandidates("", "x") != nil {
		t.Error("no member, no candidates")
	}
}

func FuzzSplitCandidates(f *testing.F) {
	f.Add("a.zip!b.txt", "a.zip")
	f.Add("a!b!c", "a")
	f.Add("!x", "")
	f.Fuzz(func(t *testing.T, member, tried string) {
		cs := splitCandidates(member, tried)
		if member == "" {
			if cs != nil {
				t.Fatal("candidates without a member")
			}
			return
		}
		if len(cs) == 0 || cs[0] != member {
			t.Fatalf("first candidate %q, want the whole path", cs)
		}
		for _, c := range cs[1:] {
			if c == "" || c == tried || !strings.HasPrefix(member, c) || member[len(c)] != '!' {
				t.Fatalf("bad candidate %q of %q", c, member)
			}
		}
	})
}

// TestScannersShareMirror runs the three scanners on one mirror at once. The
// fake Kingfisher records it if it ever sees TruffleHog's temporary alias
// branches, which only exist while TruffleHog holds the mirror lock.
func TestScannersShareMirror(t *testing.T) {
	env := testEnv(t)
	fk := newFakeKF(t)
	r := newKFRepo(t, env, "acme/kf", ScopeCompany)
	fk.set(t, 200, fullReport(t, r)...)
	tools := []string{kfTool, kfTool}
	for _, tool := range []string{"gitleaks", "trufflehog"} {
		if _, err := scan.Find(tool, "MUNCHER_"+strings.ToUpper(tool)); err == nil {
			tools = append(tools, tool, tool)
		} else {
			t.Logf("%s not installed: %v", tool, err)
		}
	}
	var wg sync.WaitGroup
	errs := make([]error, len(tools))
	for i, tool := range tools {
		wg.Add(1)
		go func(i int, tool string) {
			defer wg.Done()
			sc := Scanner{Tool: tool}
			errs[i] = sc.Run(context.Background(), env, r.e, engine.NewOut(env, sc.Name(), r.e))
		}(i, tool)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("%s: %v", tools[i], err)
		}
	}
	if b, err := os.ReadFile(filepath.Join(fk.dir, "collision")); err == nil {
		t.Errorf("Kingfisher ran while TruffleHog held alias refs: %s", b)
	}
	if b := kfGitOut(t, r.dir, "for-each-ref", aliasPrefix); b != "" {
		t.Errorf("alias refs left: %s", b)
	}
	fs, _ := env.Store.Findings(r.e.ID)
	n := 0
	for _, f := range fs {
		if f.Scanner == kfTool {
			n++
		}
	}
	if n != 7 {
		t.Errorf("%d kingfisher findings after concurrent runs, want 7", n)
	}
}

// realKingfisher returns the real binary or skips.
func realKingfisher(t *testing.T) {
	t.Helper()
	bin, err := scan.Find("kingfisher", "MUNCHER_KINGFISHER")
	if err != nil {
		t.Skip("kingfisher not installed: ", err)
	}
	if st, err := os.Stat(bin); err != nil || st.IsDir() {
		t.Skip("kingfisher not installed: ", bin)
	}
}

// TestKingfisherRealBinary runs the pinned Kingfisher through Scanner.Run on
// a fixture with a synthetic AWS-style key pair, a PEM key that a later
// commit deletes, a PR-only token and a dangling blob. Run it offline.
func TestKingfisherRealBinary(t *testing.T) {
	realKingfisher(t)
	env := testEnv(t)
	src := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, src, nil, "init", "-q", "-b", "main")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	c1 := commitAt(t, src, "Alice Tester", "alice@example.com", aliceDate, "c1", map[string][]byte{
		"aws.cfg": []byte("aws_access_key_id = " + fakeAWSID + "\naws_secret_access_key = " + fakeAWSSecret + "\n"),
		"id_ec":   pemKey,
	})
	git(t, src, nil, "rm", "-q", "id_ec")
	commitAt(t, src, "Bob Builder", "bob@example.org", bobDate, "c2", nil)
	git(t, src, nil, "checkout", "-qb", "feature")
	commitAt(t, src, "Carol PR", "carol@example.net", bobDate, "pr", map[string][]byte{"pr.sh": []byte("export GH_PAT=" + fakeToken + "\n")})
	git(t, src, nil, "update-ref", "refs/pull/2/head", "HEAD")
	git(t, src, nil, "checkout", "-q", "main")
	git(t, src, nil, "branch", "-qD", "feature")
	dir := mustMirrorPath(t, env, "github", "acme/real")
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, "", nil, "clone", "-q", "--mirror", src, dir)
	cmd := exec.Command("git", "-C", dir, "hash-object", "-w", "--stdin")
	cmd.Stdin = strings.NewReader("GITHUB_TOKEN=" + kfTokBlob + "\n")
	b, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	dangling := strings.TrimSpace(string(b))
	id, _, _ := env.Store.UpsertEntity(KRepo, "github", "acme/real", "acme/real", map[string]any{"scope": ScopeCompany, "mirror": "full", "mirror_path": dir}, 1)
	e, _ := env.Store.Entity(id)
	if err := runKF(t, env, e); err != nil {
		t.Fatal(err)
	}
	fs, _ := env.Store.Findings(id)
	rules := map[string]store.Finding{}
	for _, f := range fs {
		if f.Scanner != kfTool {
			t.Errorf("scanner %q", f.Scanner)
		}
		k := f.Rule
		if f.Commit == "" {
			k = "blob:" + f.Rule
		}
		rules[k] = f
	}
	aws, ok := rules["aws-access-token"]
	if !ok {
		t.Fatalf("no aws-access-token: %v", findingKeys(rules))
	}
	if x := extraOf(t, aws); x["raw_v2"] != fakeAWSID+":"+fakeAWSSecret || aws.Secret != fakeAWSID {
		t.Errorf("aws: secret %q raw_v2 len %d", scan.Redact(aws.Secret), len(x["raw_v2"]))
	}
	if aws.Commit != c1 || aws.Date != aliceDate || aws.File != "aws.cfg" || aws.OnBranch != 1 || aws.InHead != 1 {
		t.Errorf("aws location: %s %s %s on_branch %d in_head %d", aws.Commit, aws.Date, aws.File, aws.OnBranch, aws.InHead)
	}
	pk, ok := rules["private-key"]
	if !ok {
		t.Fatalf("no private-key: %v", findingKeys(rules))
	}
	if pk.File != "id_ec" || pk.OnBranch != 1 || pk.InHead != 0 || pk.Date != aliceDate || !strings.Contains(pk.Secret, "PRIVATE KEY") {
		t.Errorf("private key: file %q on_branch %d in_head %d date %q", pk.File, pk.OnBranch, pk.InHead, pk.Date)
	}
	var pr, blob *store.Finding
	for i := range fs {
		switch {
		case fs[i].Secret == fakeToken:
			pr = &fs[i]
		case fs[i].Secret == kfTokBlob:
			blob = &fs[i]
		}
	}
	if pr == nil || pr.OnBranch != 0 || pr.Email != "carol@example.net" {
		t.Errorf("PR-only token: %+v", pr)
	}
	if blob == nil || extraOf(t, *blob)[scan.MetaKFBlob] != dangling {
		t.Errorf("dangling blob: %+v", blob)
	}
	// Under a user namespace (unshare -r) a directory above the cache
	// belongs to an unmapped uid and Kingfisher refuses the cache. That must
	// show as the one run-level gap, and the scan must still work.
	gaps, _ := env.Store.Gaps()
	ents, _ := os.ReadDir(filepath.Join(env.Run.Path, "work", "scan", "kingfisher-cache"))
	switch {
	case len(gaps) == 0 && len(ents) > 0:
	case len(gaps) == 1 && gaps[0].Subject == "run:"+kfNoteCache && strings.Contains(gaps[0].Reason, scan.ErrNoRuleCache.Error()):
		t.Log("rule cache refused (user namespace?): ", gaps[0].Reason)
	default:
		t.Errorf("cache files %d, gaps: %+v", len(ents), gaps)
	}
}

func findingKeys(m map[string]store.Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestKingfisherNoteWithoutKingfisherJob: a run whose only mirror is a
// work-email repo schedules no Kingfisher job, yet still gets the coverage
// line, written by the other scanner's job. Not when Kingfisher is disabled.
func TestKingfisherNoteWithoutKingfisherJob(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		env := testEnv(t)
		if disabled {
			env.Run.Config.Sources = map[string]bool{kfTool: false}
		}
		newFakeKF(t)
		d := t.TempDir()
		gl := filepath.Join(d, "gitleaks")
		script := "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = --report-path ] && printf '[]' > \"$2\"; shift; done\nexit 0\n"
		if err := os.WriteFile(gl, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("MUNCHER_GITLEAKS", gl)
		r := newKFRepo(t, env, "other/kf", ScopeWorkEmail)
		sc := Scanner{Tool: "gitleaks"}
		if err := sc.Run(context.Background(), env, r.e, engine.NewOut(env, sc.Name(), r.e)); err != nil {
			t.Fatal(err)
		}
		gaps, _ := env.Store.Gaps()
		switch {
		case disabled && len(gaps) != 0:
			t.Errorf("kingfisher disabled, gaps: %+v", gaps)
		case !disabled && (len(gaps) != 1 || gaps[0].Subject != "run:"+kfNoteSkipped || !strings.HasPrefix(gaps[0].Reason, "1 work_email_commits repos")):
			t.Errorf("gaps: %+v", gaps)
		}
	}
}

// TestBlobIDsNUL: a member path holding a NUL is not sent to git, and the
// other specs of the batch still resolve.
func TestBlobIDsNUL(t *testing.T) {
	env := testEnv(t)
	r := newKFRepo(t, env, "acme/kf", ScopeCompany)
	ids := blobIDs(context.Background(), r.dir, []string{r.c1 + ":config.env", r.c2 + ":bundle.zip!x\x00y", r.c2 + ":a!b.txt", r.c1 + ":nope"})
	if ids[0] != kfGitOut(t, r.dir, "rev-parse", r.c1+":config.env") || ids[1] != "" || ids[2] != kfGitOut(t, r.dir, "rev-parse", r.c2+":a!b.txt") || ids[3] != "" {
		t.Errorf("ids = %q", ids)
	}
}

// TestKingfisherArchiveChangedAtHead: the archive was rewritten after the
// secret's commit. Its compressed bytes at HEAD prove nothing either way, so
// in_head stays unknown instead of a false 0.
func TestKingfisherArchiveChangedAtHead(t *testing.T) {
	env := testEnv(t)
	fk := newFakeKF(t)
	r := newKFRepo(t, env, "acme/kf", ScopeCompany)
	// A new HEAD whose bundle.zip differs but still holds the token.
	work := filepath.Join(t.TempDir(), "w")
	git(t, "", nil, "clone", "-q", r.dir, work)
	commitAt(t, work, "Bob Builder", "bob@example.org", bobDate, "c4", map[string][]byte{
		"bundle.zip": zipOf(t, "inner/t.env", "OTHER=1\nTOKEN="+kfTokArchive+"\n")})
	git(t, work, nil, "push", "-q", "origin", "main")
	fk.set(t, 200, kfReportLine(t, "betterleaks.github-pat", kfTokArchive, "bundle.zip!inner/t.env", r.c2, 1), kfAudit(0))
	if err := runKF(t, env, r.e); err != nil {
		t.Fatal(err)
	}
	fs, _ := env.Store.Findings(r.e.ID)
	if len(fs) != 1 || fs[0].File != "bundle.zip" || fs[0].InHead != -1 || fs[0].Context != "" {
		t.Fatalf("findings: %+v", fs)
	}
}
