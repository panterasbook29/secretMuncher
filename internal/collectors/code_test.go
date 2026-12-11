package collectors

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/gitx"
	"github.com/panterasbook29/secretMuncher/internal/locctx"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// fakeToken matches gitleaks' github-pat rule. It is not a real credential.
const fakeToken = "ghp_Zx8kQ2vR7mN4pL1sT9wY3bC6dF0gH5jK2aE7"

// fakeAWSID and fakeAWSSecret are shaped like AWS keys. They are not real.
const (
	fakeAWSID     = "AKIA" + "QYLPMN5HHHFPZAM2"
	fakeAWSSecret = "1tUm636uS1yOEcfP5pvf" + "qJ/ml36mF7AkyHsEU0IU"
)

func writeCommit(t *testing.T, dir, file, content, msg string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, nil, "add", file)
	id := []string{"GIT_AUTHOR_NAME=Jane Doe", "GIT_AUTHOR_EMAIL=jane.doe@acme.com", "GIT_COMMITTER_NAME=Jane Doe", "GIT_COMMITTER_EMAIL=jane.doe@acme.com"}
	git(t, dir, id, "commit", "-qm", msg)
}

func TestMirrorAndScan(t *testing.T) {
	env := testEnv(t)
	src := filepath.Join(t.TempDir(), "gist")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, src, nil, "init", "-q", "-b", "main")
	writeCommit(t, src, "config.env", "APP=demo\nGITHUB_TOKEN="+fakeToken+"\nDEBUG=1\n", "add config")
	writeCommit(t, src, "config.env", "APP=demo\nGITHUB_TOKEN=${GITHUB_TOKEN}\nDEBUG=1\n", "remove token")
	// A commit only reachable from a pull request ref, like a closed PR on GitHub.
	git(t, src, nil, "checkout", "-qb", "feature")
	writeCommit(t, src, "aws.ini", "aws_access_key_id = "+fakeAWSID+"\naws_secret_access_key = "+fakeAWSSecret+"\n", "pr commit")
	git(t, src, nil, "update-ref", "refs/pull/7/head", "HEAD")
	git(t, src, nil, "checkout", "-q", "main")
	git(t, src, nil, "branch", "-qD", "feature")

	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	ctx := context.Background()

	// A blobless mirror (from git_authors) is upgraded in place.
	dst := mustMirrorPath(t, env, "gist", "abc123")
	if err := Mirror(ctx, dst, "file://"+src); err != nil {
		t.Fatal(err)
	}
	if !isPartial(ctx, dst) {
		t.Fatal("expected a partial clone first")
	}

	s := env.Store
	rid, _, _ := s.UpsertEntity(KRepo, "gist", "abc123", "jdoe/abc123", map[string]any{"scope": ScopeGist, "clone_url": "file://" + src}, 2)
	repo, _ := s.Entity(rid)
	if !(CodeMirror{}).Accepts(env, repo) {
		t.Fatal("gist should be in scope")
	}
	if err := (CodeMirror{}).Run(ctx, env, repo, engine.NewOut(env, "code_mirror", repo)); err != nil {
		t.Fatal(err)
	}
	// Gists have no PRs; fetch PR heads here the way company repos get them.
	if err := MirrorFull(ctx, dst, "file://"+src, []string{pullRefspec}, "main", gitx.Opts{}); err != nil {
		t.Fatal(err)
	}
	if isPartial(ctx, dst) || hasPromisorPack(dst) {
		t.Error("mirror is still partial")
	}
	if b, _ := gitCmd(ctx, dst, "rev-list", "--all", "--objects", "--missing=print").Output(); strings.Contains(string(b), "\n?") || strings.HasPrefix(string(b), "?") {
		t.Error("mirror has missing objects")
	}
	if b, err := gitCmd(ctx, dst, "show", "HEAD~1:config.env").Output(); err != nil || !strings.Contains(string(b), fakeToken) {
		t.Fatalf("old blob not local: %v", err)
	}
	repo, _ = s.Entity(rid)
	if str(repo.Data, "mirror") != "full" {
		t.Fatalf("mirror state = %v", repo.Data["mirror"])
	}

	if _, err := scan.Find("gitleaks", "MUNCHER_GITLEAKS"); err != nil {
		t.Skip("gitleaks not installed: ", err)
	}
	sc := Scanner{Tool: "gitleaks"}
	if !sc.Accepts(env, repo) {
		t.Fatal("scanner should accept a full mirror")
	}
	if err := sc.Run(ctx, env, repo, engine.NewOut(env, sc.Name(), repo)); err != nil {
		t.Fatal(err)
	}
	fs, _ := s.Findings(rid)
	var hit *store.Finding
	for i := range fs {
		if fs[i].Secret == fakeToken {
			hit = &fs[i]
		}
	}
	if hit == nil {
		t.Fatalf("token not found: %+v", fs)
	}
	if hit.OnBranch != 1 || hit.InHead != 0 || hit.Email != "jane.doe@acme.com" {
		t.Errorf("location = on_branch %d in_head %d email %q", hit.OnBranch, hit.InHead, hit.Email)
	}
	b, err := os.ReadFile(hit.Context)
	if err != nil || !strings.Contains(string(b), ">     2  GITHUB_TOKEN="+fakeToken) {
		t.Errorf("context file %q: %v\n%s", hit.Context, err, b)
	}
	// Author-limited scan (work_email_commits scope).
	gl, _ := scan.Find("gitleaks", "MUNCHER_GITLEAKS")
	if none, err := scan.Gitleaks(ctx, gl, dst, t.TempDir(), []string{"nobody@acme.com"}); err != nil || len(none) != 0 {
		t.Errorf("author filter: %d findings, err %v", len(none), err)
	}
	if mine, err := scan.Gitleaks(ctx, gl, dst, t.TempDir(), []string{"jane.doe@acme.com"}); err != nil || len(mine) == 0 {
		t.Errorf("author filter dropped the author's own findings: err %v", err)
	}
	if hit.Context == "" {
		t.Fatal("no context")
	}
	var pr *store.Finding
	for i := range fs {
		if fs[i].Secret == fakeAWSID || fs[i].Secret == fakeAWSSecret {
			pr = &fs[i]
		}
	}
	if pr == nil || pr.OnBranch != 0 {
		t.Errorf("PR-only secret: %+v", pr)
	}
	if _, err := scan.Find("trufflehog", "MUNCHER_TRUFFLEHOG"); err == nil {
		th := Scanner{Tool: "trufflehog"}
		if err := th.Run(ctx, env, repo, engine.NewOut(env, th.Name(), repo)); err != nil {
			t.Fatal(err)
		}
		all, _ := s.Findings(rid)
		got := map[string]bool{}
		for _, f := range all {
			if f.Scanner == "trufflehog" {
				got[f.Rule] = true
				if f.Rule == "AWS" && f.OnBranch != 0 {
					t.Errorf("trufflehog AWS finding should be PR-only: %+v", f)
				}
			}
		}
		if !got["AWS"] {
			t.Errorf("trufflehog missed the PR-only AWS key: %v", got)
		}
		if b, _ := gitCmd(ctx, dst, "for-each-ref", aliasPrefix).Output(); len(b) > 0 {
			t.Errorf("alias refs left behind: %s", b)
		}
		fs = all
	}
	// Rescanning adds nothing.
	if err := sc.Run(ctx, env, repo, engine.NewOut(env, sc.Name(), repo)); err != nil {
		t.Fatal(err)
	}
	if again, _ := s.Findings(rid); len(again) != len(fs) {
		t.Errorf("rescan duplicated findings: %d -> %d", len(fs), len(again))
	}
}

func TestRepoScope(t *testing.T) {
	cases := []struct {
		e    store.Entity
		want string
	}{
		{store.Entity{Kind: KRepo, Platform: "github", Points: 8}, ScopeCompany},
		{store.Entity{Kind: KRepo, Platform: "github", Points: 2, Data: map[string]any{"scope": ScopeWorkEmail}}, ScopeWorkEmail},
		{store.Entity{Kind: KRepo, Platform: "github", Points: 0, Data: map[string]any{"scope": ScopeEmployee}}, ScopeEmployee},
		{store.Entity{Kind: KRepo, Platform: "github", Points: 2}, ""},
	}
	for _, c := range cases {
		if c.e.Data == nil {
			c.e.Data = map[string]any{}
		}
		if got := RepoScope(c.e); got != c.want {
			t.Errorf("RepoScope(%+v) = %q want %q", c.e, got, c.want)
		}
	}
}

// A repo first mirrored for an employee's work-email commits must be mirrored
// and scanned again in full once it turns out the employee owns it, and a
// mirror job must never write a stale scope back.
func TestScopeUpgradeRequeues(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	rid, _, _ := s.UpsertEntity(KRepo, "github", "jdoe/tool", "jdoe/tool", map[string]any{"scope": ScopeWorkEmail}, 2)
	repo, _ := s.Entity(rid)
	out := engine.NewOut(env, "test", repo)

	// Mirrored and scanned under work_email.
	if _, err := out.Entity(KRepo, "github", "jdoe/tool", "", map[string]any{"mirror": "full", "mirrored_scope": ScopeWorkEmail}); err != nil {
		t.Fatal(err)
	}
	for _, c := range mirrorJobsFor(repo) {
		if err := s.StartJob(c, rid); err != nil {
			t.Fatal(err)
		}
		if err := s.FinishJob(c, rid, "done", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := setScope(env, out, rid, ScopeEmployee); err != nil {
		t.Fatal(err)
	}
	repo, _ = s.Entity(rid)
	if RepoScope(repo) != ScopeEmployee || str(repo.Data, "mirror") != "stale" {
		t.Fatalf("scope %q mirror %q, want employee/stale", RepoScope(repo), str(repo.Data, "mirror"))
	}
	for _, c := range mirrorJobsFor(repo) {
		if st, _, _ := s.JobState(c, rid); st != "" {
			t.Errorf("%s job not reset: %q", c, st)
		}
	}
	// Setting the same scope again changes nothing.
	if err := setScope(env, out, rid, ScopeWorkEmail); err != nil {
		t.Fatal(err)
	}
	if repo, _ = s.Entity(rid); RepoScope(repo) != ScopeEmployee {
		t.Fatalf("scope downgraded to %q", RepoScope(repo))
	}
}

// fakeCodeSearch serves /search/code over n files of distinct sizes, with
// GitHub's limits: 100 per page, nothing past result 1000, size:lo..hi filter.
func fakeCodeSearch(t *testing.T, n int, requests *int) *httptest.Server {
	t.Helper()
	reSize := regexp.MustCompile(`size:(\d+)\.\.(\d+)`)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*requests++
		q := r.URL.Query().Get("q")
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		lo, hi := 0, 1<<30
		if m := reSize.FindStringSubmatch(q); m != nil {
			lo, _ = strconv.Atoi(m[1])
			hi, _ = strconv.Atoi(m[2])
		}
		var match []int
		for i := 0; i < n; i++ {
			if size := i * 100; size >= lo && size <= hi {
				match = append(match, i)
			}
		}
		if page > 10 {
			w.WriteHeader(422)
			return
		}
		var items []string
		for _, i := range match[min((page-1)*100, len(match)):min(page*100, len(match), 1000)] {
			items = append(items, fmt.Sprintf(`{"path":"f%d.txt","repository":{"full_name":"o/r%d"}}`, i, i%50))
		}
		if page*100 < min(len(match), 1000) {
			u := *r.URL
			v := u.Query()
			v.Set("page", strconv.Itoa(page+1))
			u.RawQuery = v.Encode()
			w.Header().Set("Link", fmt.Sprintf(`<%s%s>; rel="next"`, srv.URL, u.String()))
		}
		fmt.Fprintf(w, `{"total_count":%d,"incomplete_results":false,"items":[%s]}`, len(match), strings.Join(items, ","))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCodeSearchShards(t *testing.T) {
	for _, tc := range []struct {
		name          string
		files, budget int
		wantAll       bool
	}{
		{"fits in one query", 640, 150, true},
		{"split by size", 2500, 150, true},
		{"budget runs out", 2500, 8, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MUNCHER_CODE_SEARCH_REQUESTS", strconv.Itoa(tc.budget))
			env := testEnv(t)
			requests := 0
			srv := fakeCodeSearch(t, tc.files, &requests)
			env.GitHub = github.New(env.HTTP, []string{"test-token"})
			env.GitHub.BaseURL = srv.URL
			env.GitHub.Spacing = map[string]time.Duration{}
			did, _, _ := env.Store.UpsertEntity(KDomain, "", "acme.com", "acme.com", nil, 0)
			d, _ := env.Store.Entity(did)
			if err := (GHCodeSearch{}).Run(context.Background(), env, d, engine.NewOut(env, "gh_code_search", d)); err != nil {
				t.Fatal(err)
			}
			paths := 0
			repos, _ := env.Store.Entities(KRepo)
			for _, r := range repos {
				n, _ := r.Data["domain_hits"].(float64)
				paths += int(n)
			}
			gaps, _ := env.Store.Gaps()
			if tc.wantAll && (paths != tc.files || len(gaps) != 0) {
				t.Fatalf("read %d of %d hits, gaps %v", paths, tc.files, gaps)
			}
			if !tc.wantAll && (paths >= tc.files || len(gaps) == 0) {
				t.Fatalf("budget: read %d of %d, gaps %v", paths, tc.files, gaps)
			}
			if requests > tc.budget {
				t.Fatalf("%d requests over the budget of %d", requests, tc.budget)
			}
		})
	}
}

func TestMirrorBudget(t *testing.T) {
	t.Setenv("MUNCHER_MAX_MIRRORS", "3")
	t.Setenv("MUNCHER_MAX_THIRD_PARTY", "1")
	t.Setenv("MUNCHER_MAX_TOTAL_GB", "1")
	env := testEnv(t)
	s := env.Store
	add := func(key, scope string, kb float64, mirrored bool) store.Entity {
		d := map[string]any{"scope": scope, "size_kb": kb}
		if mirrored {
			d["mirror"], d["mirror_path"], d["mirrored_scope"] = "full", "/x/"+key, scope
		}
		id, _, _ := s.UpsertEntity(KRepo, "github", key, key, d, 2)
		e, _ := s.Entity(id)
		return e
	}
	add("o/tp1", ScopeWorkEmail, 10, true)
	add("o/emp1", ScopeEmployee, 10, true)

	if _, err := reserveMirror(s, add("o/tp2", ScopeWorkEmail, 10, false), ScopeWorkEmail, 10); !errors.Is(err, engine.ErrOverBudget) {
		t.Fatalf("third-party cap: %v", err)
	}
	rel, err := reserveMirror(s, add("o/emp2", ScopeEmployee, 10, false), ScopeEmployee, 10)
	if err != nil {
		t.Fatal(err)
	}
	// emp2 is in flight: one more non-company mirror reaches the cap of 3.
	if _, err := reserveMirror(s, add("o/emp3", ScopeEmployee, 10, false), ScopeEmployee, 10); !errors.Is(err, engine.ErrOverBudget) {
		t.Fatalf("in-flight mirrors must count: %v", err)
	}
	rel()
	// Company repos are not crowded out by the count caps, only by disk.
	if _, err := reserveMirror(s, add("acme/app", ScopeCompany, 10, false), ScopeCompany, 10); err != nil {
		t.Fatalf("company repo: %v", err)
	}
	if _, err := reserveMirror(s, add("acme/huge", ScopeCompany, 2*1024*1024, false), ScopeCompany, 2*1024*1024); !errors.Is(err, engine.ErrOverBudget) {
		t.Fatalf("disk cap: %v", err)
	}
	// Updating an existing mirror is always allowed.
	if _, err := reserveMirror(s, add("o/tp1", ScopeWorkEmail, 10, true), ScopeWorkEmail, 10); err != nil {
		t.Fatalf("existing mirror: %v", err)
	}
}

// commitFiles writes files (creating directories) and commits them.
func commitFiles(t *testing.T, dir string, files map[string][]byte, msg string) string {
	t.Helper()
	for name, b := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		git(t, dir, nil, "add", name)
	}
	id := []string{"GIT_AUTHOR_NAME=Jane Doe", "GIT_AUTHOR_EMAIL=jane.doe@acme.com", "GIT_COMMITTER_NAME=Jane Doe", "GIT_COMMITTER_EMAIL=jane.doe@acme.com"}
	git(t, dir, id, "commit", "-qm", msg)
	b, err := gitCmd(context.Background(), dir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// synthB64 returns n deterministic base64 characters (not a real key).
func synthB64(n int, seed uint32) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b := make([]byte, n)
	for i := range b {
		seed = seed*1664525 + 1013904223
		b[i] = alpha[(seed>>16)%64]
	}
	return string(b)
}

// zipOf returns a deflated zip archive holding one file.
func zipOf(t *testing.T, name, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// synthCertPEM returns a self-signed certificate for cn (fresh key, synthetic).
func synthCertPEM(t *testing.T, cn string) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn},
		NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Context capture over a real mirror: text, binary (R31), vendored, missing,
// a swallowed PEM marker (R9 rescue, R10 keygen), and a fork whose parent is
// mirrored later (backfill).
func TestLocateFindingsCtx(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	ctx := context.Background()

	const (
		boxValue = "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1u" // synthetic
		zipValue = "Zr5Tq0WmXy8Kp3LdVb7NcQ2hJ6sFa9Eu" // synthetic
		vendored = "Hk4Rw8PzLm2QxT6vNb9YcJ5sGd3Fa7Ue" // synthetic
		wideVal  = "Wd6Pq2ZsMx9LkT4vBn8YcR3hJf7Ga5Eu" // synthetic, stored as UTF-16
		decoded  = "Dc8Kp1ZqLm5XwT3vNb7YcJ2sGh4Fa9Ru" // synthetic, stored base64-encoded
	)
	var wide []byte // UTF-16LE with BOM: the HEAD bytes never hold the ASCII value
	wide = append(wide, 0xff, 0xfe)
	for _, r := range "$token = '" + wideVal + "'\r\n" {
		wide = append(wide, byte(r), 0)
	}
	root := t.TempDir()
	up := filepath.Join(root, "up")
	if err := os.MkdirAll(up, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, up, nil, "init", "-q", "-b", "main")
	upSHA := commitFiles(t, up, map[string][]byte{"app/config.env": []byte("APP=demo\nBOX_API_KEY=" + boxValue + "\n")}, "upstream")

	fork := filepath.Join(root, "fork")
	git(t, root, nil, "clone", "-q", up, fork)
	// No remote-tracking refs: like a GitHub repo, the fork only has branches.
	git(t, fork, nil, "remote", "remove", "origin")
	placeholder := "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n-----BEGIN PRIVATE KEY-----"
	var body []string
	for i := 0; i < 20; i++ {
		body = append(body, synthB64(64, uint32(i+1)))
	}
	keyFile := placeholder + "\n" + strings.Join(body, "\n") + "\n-----END PRIVATE KEY-----\n"
	forkSHA := commitFiles(t, fork, map[string][]byte{
		"keys/gen.sh":                   []byte("#!/bin/sh\nopenssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt\n"),
		"keys/ca.key":                   []byte(keyFile),
		"keys/ca.crt":                   synthCertPEM(t, "vpn.seed-corp.test"),
		"bin/tool.zip":                  zipOf(t, "cfg.ini", "token = "+zipValue+"\n"),
		"bin/old.zip":                   zipOf(t, "cfg.ini", "token = "+zipValue+"\nv = 1\n"),
		"lib/openssl-1.1.1w/LICENSE":    []byte("synthetic license text\n"),
		"lib/openssl-1.1.1w/crypto/x.c": []byte("static const char *k = \"" + vendored + "\";\n"),
		"win/settings.ps1":              wide,
		"app/encoded.yml":               []byte("blob: " + base64.StdEncoding.EncodeToString([]byte(decoded)) + "\n"),
	}, "fork commit")
	commitFiles(t, fork, map[string][]byte{"bin/old.zip": zipOf(t, "cfg.ini", "rotated\n")}, "rotate")

	forkDst := mustMirrorPath(t, env, "github", "jdoe/up")
	if err := MirrorFull(ctx, forkDst, "file://"+fork, nil, "main", gitx.Opts{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.UpsertEntity(KRepo, "github", "acme/up", "acme/up", map[string]any{"scope": ScopeCompany}, 0); err != nil {
		t.Fatal(err)
	}
	rid, _, err := s.UpsertEntity(KRepo, "github", "jdoe/up", "jdoe/up", map[string]any{
		"scope": ScopeEmployee, "fork": true, "parent": "acme/up", "mirror": "full", "mirror_path": forkDst}, 0)
	if err != nil {
		t.Fatal(err)
	}
	add := func(rule, scanner, file, commit, secret string, line int) {
		t.Helper()
		if _, err := s.AddFinding(store.Finding{RepoID: rid, Scanner: scanner, Rule: rule, SecretHash: scan.Hash(secret), Secret: secret,
			File: file, Commit: commit, Author: "Jane Doe", Email: "jane.doe@acme.com", Date: "2024-01-02T03:04:05Z", Line: line,
			OnBranch: -1, InHead: -1}); err != nil {
			t.Fatal(err)
		}
	}
	add("Box", "trufflehog", "app/config.env", upSHA, boxValue, 2)
	add("private-key", "gitleaks", "keys/ca.key", forkSHA, placeholder, 1)
	add("generic-api-key", "trufflehog", "bin/tool.zip", forkSHA, zipValue, 0)
	add("generic-api-key", "trufflehog", "bin/old.zip", forkSHA, zipValue, 0)
	add("generic-api-key", "gitleaks", "lib/openssl-1.1.1w/crypto/x.c", forkSHA, vendored, 1)
	add("generic-api-key", "gitleaks", "gone/missing.txt", forkSHA, vendored, 1)
	add("generic-api-key", "trufflehog", "win/settings.ps1", forkSHA, wideVal, 1)
	add("generic-api-key", "trufflehog", "app/encoded.yml", forkSHA, decoded, 1)

	repo, _ := s.Entity(rid)
	if err := locateFindings(ctx, env, repo); err != nil {
		t.Fatal(err)
	}
	byFile := func() map[string][]store.Finding {
		fs, err := s.Findings(rid)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string][]store.Finding{}
		for _, f := range fs {
			if f.Ctx == "" {
				t.Errorf("no ctx: %s %s", f.Rule, f.File)
			}
			m[f.File] = append(m[f.File], f)
		}
		return m
	}
	got := byFile()
	ctxOf := func(f store.Finding) locctx.Ctx {
		t.Helper()
		c := locctx.Parse(f.Ctx)
		if c == nil {
			t.Fatalf("bad ctx %q", f.Ctx)
		}
		return *c
	}

	cfg := ctxOf(got["app/config.env"][0])
	if cfg.Kind != "text" || !cfg.Literal || cfg.Line != "BOX_API_KEY="+boxValue || !reflect.DeepEqual(cfg.Keys, []string{"BOX_API_KEY"}) || cfg.InParent != nil {
		t.Errorf("config.env ctx: %+v", cfg)
	}

	// R31: the archive is unchanged at HEAD, though its bytes never hold the value.
	if f := got["bin/tool.zip"][0]; f.InHead != 1 || ctxOf(f).Kind != "binary" || ctxOf(f).BlobInHead == nil || !*ctxOf(f).BlobInHead {
		t.Errorf("tool.zip: in_head %d ctx %s", f.InHead, f.Ctx)
	}
	if f := got["bin/old.zip"][0]; f.InHead != 0 || ctxOf(f).BlobInHead == nil || *ctxOf(f).BlobInHead {
		t.Errorf("old.zip: in_head %d ctx %s", f.InHead, f.Ctx)
	}
	if c := ctxOf(got["lib/openssl-1.1.1w/crypto/x.c"][0]); !c.VendorDir || !c.Literal {
		t.Errorf("vendored: %+v", c)
	}
	if c := ctxOf(got["gone/missing.txt"][0]); c.Kind != "missing" {
		t.Errorf("missing path: %+v", c)
	}
	// R31 beyond archives: UTF-16 text and a value the scanner decoded are
	// not in the HEAD bytes, but the blob is unchanged at HEAD.
	if f := got["win/settings.ps1"][0]; f.InHead != 1 || ctxOf(f).Kind != "utf16" || !ctxOf(f).Literal || ctxOf(f).BlobInHead != nil {
		t.Errorf("utf-16 file: in_head %d ctx %s", f.InHead, f.Ctx)
	}
	if f := got["app/encoded.yml"][0]; f.InHead != 1 || ctxOf(f).Literal || ctxOf(f).BlobInHead != nil {
		t.Errorf("decoded value: in_head %d ctx %s", f.InHead, f.Ctx)
	}

	// R9: the marker row, and the key block behind it as its own finding.
	keys := got["keys/ca.key"]
	if len(keys) != 2 {
		t.Fatalf("ca.key findings: %d, want marker row + rescued key", len(keys))
	}
	var marker, rescued store.Finding
	for _, f := range keys {
		if f.Secret == placeholder {
			marker = f
		} else {
			rescued = f
		}
	}
	mc := ctxOf(marker)
	if mc.PEMAfterKey == nil || !*mc.PEMAfterKey || !mc.Keygen || !reflect.DeepEqual(mc.CertNames, []string{"vpn.seed-corp.test"}) {
		t.Errorf("marker ctx: %+v", mc)
	}
	wantKey := "-----BEGIN PRIVATE KEY-----\n" + strings.Join(body, "\n") + "\n-----END PRIVATE KEY-----"
	if rescued.Secret != wantKey || rescued.SecretHash != scan.Hash(wantKey) || rescued.Line != 4 || rescued.Rule != "private-key" ||
		rescued.Scanner != "gitleaks" || rescued.Commit != forkSHA || rescued.Email != "jane.doe@acme.com" {
		t.Errorf("rescued finding: %+v", rescued)
	}
	if rescued.OnBranch != 1 || rescued.InHead != 1 || rescued.Context == "" {
		t.Errorf("rescued finding not located: on_branch %d in_head %d context %q", rescued.OnBranch, rescued.InHead, rescued.Context)
	}
	if rc := ctxOf(rescued); !rc.Literal || rc.PEMAfterKey != nil || !rc.Keygen || rc.Line != "-----BEGIN PRIVATE KEY-----" {
		t.Errorf("rescued ctx: %+v", rc)
	}

	// Idempotent: locating again adds nothing and keeps every ctx.
	if err := locateFindings(ctx, env, repo); err != nil {
		t.Fatal(err)
	}
	if fs, _ := s.Findings(rid); len(fs) != 9 {
		t.Errorf("relocate: %d findings, want 9", len(fs))
	}

	// The parent gets mirrored later; the backfill captures new findings and
	// records which fork commits are upstream.
	upDst := mustMirrorPath(t, env, "github", "acme/up")
	if err := MirrorFull(ctx, upDst, "file://"+up, nil, "main", gitx.Opts{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.UpsertEntity(KRepo, "github", "acme/up", "", map[string]any{"mirror": "full", "mirror_path": upDst}, 0); err != nil {
		t.Fatal(err)
	}
	add("generic-api-key", "gitleaks", "app/config.env", upSHA, "demo", 1)
	if err := BackfillCtx(ctx, env); err != nil {
		t.Fatal(err)
	}
	got = byFile()
	for _, f := range got["app/config.env"] {
		if c := ctxOf(f); c.InParent == nil || !*c.InParent {
			t.Errorf("%s in config.env: in_parent %v", f.Secret, c.InParent)
		}
	}
	if c := ctxOf(got["bin/tool.zip"][0]); c.InParent == nil || *c.InParent {
		t.Errorf("fork-only commit: in_parent %v", c.InParent)
	}
	if c := ctxOf(got["app/config.env"][0]); c.Kind != "text" {
		t.Errorf("backfilled ctx: %+v", c)
	}
}

func TestWorkCopies(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	add := func(key, scope, mirror string, shas ...string) int64 {
		m := map[string]any{}
		for _, h := range shas {
			m[h] = true
		}
		id, _, _ := s.UpsertEntity(KRepo, "github", key, key, map[string]any{"scope": scope, "work_shas": m, "mirror": mirror}, 2)
		return id
	}
	get := func(id int64) store.Entity { e, _ := s.Entity(id); return e }
	orig := add("acme/app", ScopeCompany, "full", "a1", "a2")
	copy1 := add("someone/app", ScopeWorkEmail, "", "a1", "a2")
	own := add("jdoe/fork-plus", ScopeWorkEmail, "", "a1", "b9") // b9 is only here
	pending := add("acme/lib", ScopeCompany, "", "c3")           // not mirrored yet
	copy2 := add("other/lib", ScopeWorkEmail, "", "c3")
	for id, want := range map[int64]string{copy1: "acme/app", own: "", orig: "", copy2: ""} {
		if got, err := workCopyOf(s, get(id)); err != nil || got != want {
			t.Errorf("%s: copy of %q (%v), want %q", get(id).Key, got, err, want)
		}
	}
	_ = pending
	// A capped commit list is incomplete: never a copy.
	_, _, _ = s.UpsertEntity(KRepo, "github", "someone/app", "", map[string]any{"work_shas_capped": true}, 2)
	if got, _ := workCopyOf(s, get(copy1)); got != "" {
		t.Errorf("capped list treated as a copy of %q", got)
	}
	// Two unmirrored copies never skip each other.
	x := add("u1/tool", ScopeWorkEmail, "", "d4")
	y := add("u2/tool", ScopeWorkEmail, "", "d4")
	for _, id := range []int64{x, y} {
		if got, _ := workCopyOf(s, get(id)); got != "" {
			t.Errorf("%s skipped as a copy of an unmirrored repo %q", get(id).Key, got)
		}
	}
	// An original that is no longer mirrored re-queues its copies.
	_, _, _ = s.UpsertEntity(KRepo, "github", "u2/tool", "", map[string]any{"mirror": "skipped", "copy_of": "u1/tool"}, 2)
	_ = s.StartJob("code_mirror", y)
	_ = s.FinishJob("code_mirror", y, "done", "")
	if err := requeueCopies(s, "u1/tool"); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := s.JobState("code_mirror", y); st != "" {
		t.Errorf("copy not re-queued: %q", st)
	}
}

// New commits on a repo skipped as a copy re-queue its mirror job.
func TestWorkCommitsRequeueCopy(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	id, _, _ := s.UpsertEntity(KRepo, "github", "third/proj", "third/proj", map[string]any{
		"scope": ScopeWorkEmail, "mirror": "skipped", "copy_of": "acme/proj", "work_shas": map[string]any{"s1": true}}, 2)
	_ = s.StartJob("code_mirror", id)
	_ = s.FinishJob("code_mirror", id, "done", "")
	e, _ := s.Entity(id)
	if _, err := addWorkCommits(env, engine.NewOut(env, "gh_commit_email", e), "third/proj", map[string]any{"work_shas": map[string]any{"c1": true}}); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := s.JobState("code_mirror", id); st != "" {
		t.Errorf("copy not re-queued after new commits: %q", st)
	}
	if e, _ = s.Entity(id); len(e.Data["work_shas"].(map[string]any)) != 2 {
		t.Errorf("work_shas not merged: %v", e.Data["work_shas"])
	}
	// A later full mirror clears the old skip (CodeMirror writes nil).
	_, _, _ = s.UpsertEntity(KRepo, "github", "third/proj", "", map[string]any{"mirror": "full", "skip_reason": nil, "copy_of": nil}, 2)
	if e, _ = s.Entity(id); e.Data["copy_of"] != nil || e.Data["skip_reason"] != nil {
		t.Errorf("skip not cleared: %v", e.Data)
	}
}

func TestPrivateNeverMirrored(t *testing.T) {
	env := testEnv(t)
	id, _, _ := env.Store.UpsertEntity(KRepo, "gist", "abc123", "abc123", map[string]any{"scope": ScopeGist, "private": true}, 2)
	e, _ := env.Store.Entity(id)
	if err := (CodeMirror{}).Run(context.Background(), env, e, engine.NewOut(env, "code_mirror", e)); err != nil {
		t.Fatal(err)
	}
	e, _ = env.Store.Entity(id)
	if str(e.Data, "mirror") != "skipped" || str(e.Data, "mirror_path") != "" || !strings.Contains(str(e.Data, "skip_reason"), "private") {
		t.Errorf("private repo: %v", e.Data)
	}
}

func TestValueInHead(t *testing.T) {
	v := "q7mZpL2xVb9KtR4n" // synthetic
	for pre := 0; pre < 3; pre++ {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
			blob := []byte("config: " + enc.EncodeToString([]byte(strings.Repeat("x", pre)+v+"tail")) + "\n")
			if !valueInHead(blob, string(blob), v, "", true) {
				t.Errorf("base64 at offset %d not found", pre)
			}
		}
	}
	utf16 := "token = " + v // as decoded text, absent from the raw bytes
	if !valueInHead([]byte{0xff, 0xfe, 't', 0}, utf16, v, "", false) {
		t.Error("decoded text not searched")
	}
	if !valueInHead([]byte("KEY="+v), "", v, "", false) {
		t.Error("raw bytes not searched (a binary HEAD has no text)")
	}
	if valueInHead([]byte("nothing here"), "nothing here", v, "", true) {
		t.Error("false positive")
	}
}

// An over-budget exit records its own reason: an earlier copy note never
// outlives it.
func TestOverBudgetClearsCopyNote(t *testing.T) {
	t.Setenv("MUNCHER_MAX_MIRRORS", "1")
	env := testEnv(t)
	s := env.Store
	s.UpsertEntity(KRepo, "gist", "full1", "full1", map[string]any{"scope": ScopeGist, "mirror": "full", "mirror_path": "/x/full1", "mirrored_scope": ScopeGist}, 2)
	id, _, _ := s.UpsertEntity(KRepo, "gist", "abc123", "abc123", map[string]any{"scope": ScopeGist, "mirror": "skipped",
		"copy_of": "gone/proj", "skip_reason": "copy: every company-address commit found here is already mirrored in gone/proj"}, 2)
	e, _ := s.Entity(id)
	err := (CodeMirror{}).Run(context.Background(), env, e, engine.NewOut(env, "code_mirror", e))
	if !errors.Is(err, engine.ErrOverBudget) {
		t.Fatalf("want over budget, got %v", err)
	}
	e, _ = s.Entity(id)
	if e.Data["copy_of"] != nil || strings.HasPrefix(str(e.Data, "skip_reason"), "copy:") || str(e.Data, "mirror") != "skipped" {
		t.Errorf("stale copy note: %v", e.Data)
	}
}
