package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// fixCommit is one commit of a fixture repo. The committer defaults to the
// author, and files default to one file named after the commit.
type fixCommit struct {
	an, ae string
	cn, ce string
	msg    string
	files  map[string]string
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(b))
}

// fixtureRepo builds a non-bare repo and returns it with its commit SHAs in
// commit order.
func fixtureRepo(t *testing.T, commits []fixCommit) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, nil, "init", "-q", "-b", "main")
	var shas []string
	for i, c := range commits {
		files := c.files
		if files == nil {
			files = map[string]string{fmt.Sprintf("f%d.txt", i): fmt.Sprint(i)}
		}
		for name, body := range files {
			p := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			git(t, dir, nil, "add", name)
		}
		cn, ce := c.cn, c.ce
		if cn == "" && ce == "" {
			cn, ce = c.an, c.ae
		}
		msg := c.msg
		if msg == "" {
			msg = fmt.Sprintf("commit %d", i)
		}
		mf := filepath.Join(t.TempDir(), "msg")
		if err := os.WriteFile(mf, []byte(msg), 0o644); err != nil {
			t.Fatal(err)
		}
		date := fmt.Sprintf("2024-01-%02dT10:00:00Z", i+1)
		git(t, dir, []string{"GIT_AUTHOR_NAME=" + c.an, "GIT_AUTHOR_EMAIL=" + c.ae, "GIT_COMMITTER_NAME=" + cn,
			"GIT_COMMITTER_EMAIL=" + ce, "GIT_AUTHOR_DATE=" + date, "GIT_COMMITTER_DATE=" + date}, "commit", "-q", "-F", mf)
		shas = append(shas, gitOut(t, dir, "rev-parse", "HEAD"))
	}
	return dir, shas
}

// mirrorRepo clones src as the full mirror of a repo entity at depth.
func mirrorRepo(t *testing.T, env *engine.Env, src, platform, key string, depth int, data map[string]any) store.Entity {
	t.Helper()
	dst := mustMirrorPath(t, env, platform, key)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, filepath.Dir(dst), nil, "clone", "-q", "--mirror", src, dst)
	if data == nil {
		data = map[string]any{}
	}
	data["mirror"], data["mirror_path"] = "full", dst
	id, _, err := env.Store.UpsertEntity(KRepo, platform, key, key, data, depth)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := env.Store.Entity(id)
	return e
}

func runIdentities(t *testing.T, env *engine.Env, e store.Entity) error {
	t.Helper()
	cur, err := env.Store.Entity(e.ID)
	if err != nil {
		t.Fatal(err)
	}
	return GitIdentities{}.Run(context.Background(), env, cur, engine.NewOut(env, "git_identities", cur))
}

func entityOf(t *testing.T, s *store.Store, kind, platform, key string) (store.Entity, bool) {
	t.Helper()
	id, err := s.Lookup(kind, platform, key)
	if err != nil {
		t.Fatal(err)
	}
	if id == 0 {
		return store.Entity{}, false
	}
	e, err := s.Entity(id)
	if err != nil {
		t.Fatal(err)
	}
	return e, true
}

func hasFeature(t *testing.T, s *store.Store, id int64, feature string) (store.Evidence, bool) {
	t.Helper()
	evs, err := s.Evidence(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev.Feature == feature {
			return ev, true
		}
	}
	return store.Evidence{}, false
}

func personOwning(t *testing.T, env *engine.Env, addr string) store.Entity {
	t.Helper()
	pid, err := personForEmail(env, addr)
	if err != nil || pid == 0 {
		t.Fatalf("%s has no person (%v)", addr, err)
	}
	p, _ := env.Store.Entity(pid)
	return p
}

func pairScore(t *testing.T, s *store.Store, pid, aid int64) (float64, []string) {
	t.Helper()
	ms, err := s.Matches(pid, aid)
	if err != nil {
		t.Fatal(err)
	}
	return PairScore(ms)
}

// TestGitIdentities runs the harvest on the bottomup C.5 fixture: an
// employee repo with a second address, a smart-quoted, upper-case and
// plus-tagged address, trailers, a role and a machine address, a noreply
// alias, a .mailmap, a package.json and a client hostname; a third-party repo
// with a known and an unknown address; a fork with inherited and own commits;
// a copy; and a blobless (authors) mirror.
func TestGitIdentities(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	var resets []string
	authorResetHook = func(id int64, jobs []string) {
		e, _ := s.Entity(id)
		resets = append(resets, e.Key+":"+strings.Join(jobs, ","))
	}
	defer func() { authorResetHook = nil }()

	// Jane is known from the start (an earlier collector found her).
	co, _, _ := s.UpsertEntity(KCompany, "", "acme", "Acme Corp", nil, 0)
	coE, _ := s.Entity(co)
	seedOut := engine.NewOut(env, "test", coE)
	if _, _, err := ownerOrCreate(env, seedOut, "jane.doe@acme.com", mustName(t, "Jane Doe"), true, ""); err != nil {
		t.Fatal(err)
	}

	emp, _ := fixtureRepo(t, []fixCommit{
		{an: "Jane Doe", ae: "jane.doe@acme.com", msg: "work\n\nCo-authored-by: Lee Chen <lee.chen@acme.com>\nSigned-off-by: Sam Roe <sam.roe@acme.com>>\n"},
		{an: "Jane Doe", ae: "JANE+gh@ACME.com"},
		{an: "Kim Park", ae: "kim.park@acme.com”"},
		{an: "Jane Doe", ae: "123+JaneDoe@users.noreply.github.com"},
		{an: "Ext Person", ae: "ext@gmail.com"},
		{an: "Ops Person", ae: "ops@acme.clientcorp.com"},
		{an: "dev", ae: "dev@laptop.local"},
		{an: "Acme Info", ae: "info@acme.com"},
		{an: "root", ae: "root@build01.acme.com"},
		{an: "Bo Lane", ae: "bo@acme-labs.io"},
		{an: "dependabot[bot]", ae: "49699333+dependabot[bot]@users.noreply.github.com"},
		{an: "Jane Doe", ae: "jane.doe@acme.com", files: map[string]string{
			".mailmap":     "Jane Doe <jane.doe@acme.com> <98765+jdoe-alt@users.noreply.github.com>\n",
			"package.json": `{"name":"tool","author":"Pat Lee <pat.lee@acme.com>","contributors":["Vendor <x@vendor.example>"]}`,
		}},
	})
	empRepo := mirrorRepo(t, env, emp, "github", "jdoe/tool", 6, map[string]any{"scope": ScopeEmployee, "fork": false})

	third, thirdSHAs := fixtureRepo(t, []fixCommit{
		{an: "Jane Doe", ae: "jane.doe@acme.com"},
		{an: "Ann Bell", ae: "ann.bell@acme.com"},
		{an: "Stranger", ae: "someone@else.example"},
	})
	thirdRepo := mirrorRepo(t, env, third, "github", "upstream/lib", 5, map[string]any{"scope": ScopeWorkEmail, "fork": false})
	doneJobs(t, s, thirdRepo.ID, "code_mirror", "scan_gitleaks")

	fork, forkSHAs := fixtureRepo(t, []fixCommit{
		{an: "Zed Ray", ae: "zed.ray@acme.com"},
		{an: "Zed Ray", ae: "55+zedray@users.noreply.github.com"},
		{an: "Liz Moe", ae: "liz.moe@acme.com"},
		{an: "Liz Moe", ae: "66+lizmoe@users.noreply.github.com", files: map[string]string{".mailmap": "Zed Ray <zed.ray@acme.com> <55+zedray@users.noreply.github.com>\n"}},
	})
	forkRepo := mirrorRepo(t, env, fork, "github", "jdoe/forked", 4, map[string]any{"scope": ScopeEmployee, "fork": true,
		"ahead_by": 2, "ahead_shas": []any{forkSHAs[2], forkSHAs[3]}})

	// A re-upload of a company repo: its commits are the company's.
	if _, _, err := s.UpsertEntity(KRepo, "github", "acme/app", "acme/app", map[string]any{"scope": ScopeCompany, "mirror": "full"}, 1); err != nil {
		t.Fatal(err)
	}
	cp, _ := fixtureRepo(t, []fixCommit{
		{an: "Max Ford", ae: "max.ford@acme.com"},
		{an: "Max Ford", ae: "77+maxford@users.noreply.github.com"},
	})
	copyRepo := mirrorRepo(t, env, cp, "github", "someone/app", 5, map[string]any{"scope": ScopeWorkEmail, "copy_of": "acme/app"})
	doneJobs(t, s, copyRepo.ID, "scan_gitleaks")

	for _, r := range []store.Entity{empRepo, thirdRepo, forkRepo, copyRepo} {
		if !(GitIdentities{}).Accepts(env, r) {
			t.Fatalf("%s not accepted", r.Key)
		}
		if err := runIdentities(t, env, r); err != nil {
			t.Fatalf("%s: %v", r.Key, err)
		}
	}

	// Emails that must exist, and the ones that must not.
	for _, a := range []string{"jane.doe@acme.com", "jane+gh@acme.com", "kim.park@acme.com", "lee.chen@acme.com", "sam.roe@acme.com",
		"info@acme.com", "root@build01.acme.com", "pat.lee@acme.com", "ann.bell@acme.com", "zed.ray@acme.com", "liz.moe@acme.com", "max.ford@acme.com"} {
		if _, ok := entityOf(t, s, KEmail, "", a); !ok {
			t.Errorf("email %s missing", a)
		}
	}
	for _, a := range []string{"ext@gmail.com", "dev@laptop.local", "someone@else.example", "x@vendor.example", "ops@acme.clientcorp.com"} {
		if _, ok := entityOf(t, s, KEmail, "", a); ok {
			t.Errorf("off-domain address %s stored", a)
		}
	}
	// The client hostname appears nowhere: no entity, no data, no gap.
	all, _ := s.Entities("")
	for _, e := range all {
		js, _ := json.Marshal(e)
		if strings.Contains(string(js), "clientcorp") || strings.Contains(string(js), "laptop.local") {
			t.Errorf("client or machine host stored in %s %s", e.Kind, e.Key)
		}
	}
	gaps, _ := s.Gaps()
	for _, g := range gaps {
		if strings.Contains(g.Reason+g.Subject, "clientcorp") {
			t.Errorf("client host in a gap: %+v", g)
		}
	}
	if e, _ := entityOf(t, s, KRepo, "github", "jdoe/tool"); e.Data["foreign_company_hosts"] != 1.0 {
		t.Errorf("foreign host count = %v", e.Data["foreign_company_hosts"])
	}

	// Anchored depth: found in a depth-6 repo, the address and person sit at 2.
	kim, _ := entityOf(t, s, KEmail, "", "kim.park@acme.com")
	kimP := personOwning(t, env, "kim.park@acme.com")
	if kim.Depth != engine.AnchorDepth || kimP.Depth != engine.AnchorDepth {
		t.Errorf("kim depths: email %d person %d", kim.Depth, kimP.Depth)
	}
	if kimP.Points != PtsCommitCompanyEmail || kim.Points != PtsCommitCompanyEmail {
		t.Errorf("kim points: person %v email %v", kimP.Points, kim.Points)
	}
	// The plus-tagged spelling links to the same person by name.
	if personOwning(t, env, "jane+gh@acme.com").ID != personOwning(t, env, "jane.doe@acme.com").ID {
		t.Error("jane+gh not linked to Jane Doe")
	}
	// Trailer-only and manifest-only addresses are worth 5.
	for addr, feat := range map[string]string{"lee.chen@acme.com": featTrailerAddress, "sam.roe@acme.com": featTrailerAddress, "pat.lee@acme.com": featManifestAddress} {
		p := personOwning(t, env, addr)
		if _, ok := hasFeature(t, s, p.ID, feat); !ok || p.Points != PtsRecordCompanyEmail {
			t.Errorf("%s: person %s points %v, want %s 5", addr, p.Key, p.Points, feat)
		}
		e, _ := entityOf(t, s, KEmail, "", addr)
		if _, ok := hasFeature(t, s, e.ID, featCommitAddress); ok {
			t.Errorf("%s: a trailer or manifest address got commit evidence", addr)
		}
	}
	// Role and machine addresses: no person, no points.
	info, _ := entityOf(t, s, KEmail, "", "info@acme.com")
	root, _ := entityOf(t, s, KEmail, "", "root@build01.acme.com")
	if !boolean(info.Data, "role_address") || info.Points != 0 || !boolean(root.Data, "internal_domain") || root.Points != 0 {
		t.Errorf("role %+v machine %+v", info, root)
	}
	for _, id := range []int64{info.ID, root.ID} {
		if ps, _ := s.Sources(id, "has_email"); len(ps) != 0 {
			t.Errorf("role or machine address %d has a person", id)
		}
	}
	if h, ok := entityOf(t, s, KHost, "", "build01.acme.com"); !ok || !boolean(h.Data, "lead") {
		t.Errorf("machine host lead missing: %+v", h)
	}
	if d, ok := entityOf(t, s, KDomain, "", "acme-labs.io"); !ok || !boolean(d.Data, "lead") || isSeed(d) || d.Points != 0 {
		t.Errorf("alternate domain lead: %+v", d)
	}

	// Noreply alias with the same name: same_as level. The .mailmap alias: 6.
	jane := personOwning(t, env, "jane.doe@acme.com")
	acct := func(login string) (store.Entity, bool) { return entityOf(t, s, KAccount, "github", login) }
	if a, ok := acct("janedoe"); !ok {
		t.Error("noreply alias account missing")
	} else if got, fs := pairScore(t, s, jane.ID, a.ID); got != MNoreplyAlias+MNameRare {
		t.Errorf("jane/janedoe score %v %v", got, fs)
	}
	if a, ok := acct("jdoe-alt"); !ok {
		t.Error(".mailmap alias account missing")
	} else if got, _ := pairScore(t, s, jane.ID, a.ID); got != MMailmapAlias {
		t.Errorf("jane/jdoe-alt score %v", got)
	}
	// Bots never become accounts.
	if _, ok := acct("dependabot[bot]"); ok {
		t.Error("bot account created")
	}

	// Fork: the inherited author is harvested but tied to nothing, the own
	// commits are. The parent's .mailmap ties nothing either.
	personOwning(t, env, "zed.ray@acme.com")
	if _, ok := acct("zedray"); ok {
		t.Error("an inherited noreply commit created an account")
	}
	liz := personOwning(t, env, "liz.moe@acme.com")
	if a, ok := acct("lizmoe"); !ok {
		t.Error("own fork commit did not tie its noreply alias")
	} else if got, _ := pairScore(t, s, liz.ID, a.ID); got != MNoreplyAlias+MNameRare {
		t.Errorf("liz/lizmoe score %v", got)
	}

	// Third-party repo: both company addresses become allowed authors, with
	// their commits, and gitleaks is re-queued.
	tr, _ := s.Entity(thirdRepo.ID)
	allowed, _ := allowedAuthors(s, tr.ID)
	if !allowed["jane.doe@acme.com"] || !allowed["ann.bell@acme.com"] || len(allowed) != 2 {
		t.Errorf("allowed authors %v", allowed)
	}
	shas, _ := tr.Data["work_shas"].(map[string]any)
	if shas[thirdSHAs[0]] == nil || shas[thirdSHAs[1]] == nil || shas[thirdSHAs[2]] != nil {
		t.Errorf("work_shas %v", shas)
	}
	if jobState(s, "scan_gitleaks", tr.ID) != "" {
		t.Error("gitleaks not re-queued for new authors")
	}
	// The copy: Max exists, but the copy gets no allowed author, no rescan,
	// and the noreply login ties nothing.
	personOwning(t, env, "max.ford@acme.com")
	if allowed, _ := allowedAuthors(s, copyRepo.ID); len(allowed) != 0 {
		t.Errorf("copy got allowed authors %v", allowed)
	}
	if jobState(s, "scan_gitleaks", copyRepo.ID) != "done" {
		t.Error("copy re-queued")
	}
	if _, ok := acct("maxford"); ok {
		t.Error("a copy's noreply login created an account")
	}
	// The employee repo is no third-party repo: no allowed author there.
	if allowed, _ := allowedAuthors(s, empRepo.ID); len(allowed) != 0 {
		t.Errorf("employee repo got allowed authors %v", allowed)
	}

	// Rerun: nothing is re-queued again (each address once per repo).
	n := len(resets)
	doneJobs(t, s, tr.ID, "scan_gitleaks")
	for _, r := range []store.Entity{empRepo, thirdRepo, forkRepo, copyRepo} {
		if err := runIdentities(t, env, r); err != nil {
			t.Fatal(err)
		}
	}
	if len(resets) != n || jobState(s, "scan_gitleaks", tr.ID) != "done" {
		t.Errorf("rerun re-queued: %v", resets[n:])
	}
	for _, r := range resets {
		if !strings.HasPrefix(r, "upstream/lib:") {
			t.Errorf("unexpected reset %s", r)
		}
	}
}

// A blobless (G10 authors) mirror is read from commit objects alone: with
// the remote gone, the harvest still works and fetches nothing.
func TestGitIdentitiesBloblessMirror(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	src, _ := fixtureRepo(t, []fixCommit{
		{an: "Ray Cole", ae: "ray.cole@acme.com", msg: "x\n\nCo-authored-by: Una Fox <una.fox@acme.com>\n", files: map[string]string{"package.json": `{"author":"Vic Hart <vic.hart@acme.com>"}`}},
	})
	git(t, src, nil, "config", "uploadpack.allowFilter", "true")
	dst := mustMirrorPath(t, env, "github", "third/blobless")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, filepath.Dir(dst), nil, "-c", "protocol.file.allow=always", "clone", "-q", "--bare", "--filter=blob:none", "file://"+src, dst)
	git(t, dst, nil, "remote", "set-url", "origin", "file://"+filepath.Join(t.TempDir(), "gone"))
	before := gitOut(t, dst, "count-objects", "-v")
	id, _, _ := s.UpsertEntity(KRepo, "github", "third/blobless", "third/blobless",
		map[string]any{"scope": ScopeWorkEmail, "mirror": "authors", "mirror_path": dst, "mirror_authors": []any{}}, 3)
	e, _ := s.Entity(id)
	doneJobs(t, s, id, mirrorJobsFor(e)...)
	if err := runIdentities(t, env, e); err != nil {
		t.Fatal(err)
	}
	if after := gitOut(t, dst, "count-objects", "-v"); after != before {
		t.Errorf("objects changed:\n%s\n%s", before, after)
	}
	personOwning(t, env, "ray.cole@acme.com")
	personOwning(t, env, "una.fox@acme.com")
	// Manifests are not read on an authors mirror (their blobs are absent).
	if _, ok := entityOf(t, s, KEmail, "", "vic.hart@acme.com"); ok {
		t.Error("manifest read on a blobless mirror")
	}
	// A new author of an authors mirror re-queues every mirror job.
	if jobState(s, "code_mirror", id) != "" {
		t.Error("view not rebuilt for a new author")
	}
}

// Synthetic artifact repos are never harvested.
func TestGitIdentitiesSkipsArtifacts(t *testing.T) {
	env := testEnv(t)
	e := store.Entity{Kind: KRepo, Platform: "npm", Key: "pkg", Data: map[string]any{"artifact": "npm", "mirror": "full", "mirror_path": "/x"}}
	if (GitIdentities{}).Accepts(env, e) {
		t.Error("artifact repo accepted")
	}
	if err := (GitIdentities{}).Run(context.Background(), env, e, engine.NewOut(env, "git_identities", e)); !errors.Is(err, ErrArtifactRepo) {
		t.Errorf("Run on an artifact: %v", err)
	}
	for _, m := range []string{"skipped", "stale", ""} {
		if (GitIdentities{}).Accepts(env, store.Entity{Kind: KRepo, Data: map[string]any{"mirror": m, "mirror_path": "/x"}}) {
			t.Errorf("mirror %q accepted", m)
		}
	}
}

// A third-party repo creates at most MUNCHER_BOTTOMUP_MAX_NEW_PER_REPO new
// addresses, the busiest first, with a gap for the rest.
func TestGitIdentitiesNewPerRepoCap(t *testing.T) {
	t.Setenv(maxNewPerRepoVar, "2")
	env := testEnv(t)
	var cs []fixCommit
	for i, n := range []string{"Amy Ash", "Ben Birch", "Cal Cedar", "Dee Dunn"} {
		for j := 0; j <= 3-i; j++ {
			cs = append(cs, fixCommit{an: n, ae: strings.ToLower(strings.ReplaceAll(n, " ", ".")) + "@acme.com"})
		}
	}
	src, _ := fixtureRepo(t, cs)
	r := mirrorRepo(t, env, src, "github", "big/dump", 3, map[string]any{"scope": ScopeWorkEmail})
	if err := runIdentities(t, env, r); err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{"amy.ash@acme.com": true, "ben.birch@acme.com": true, "cal.cedar@acme.com": false, "dee.dunn@acme.com": false} {
		if _, ok := entityOf(t, env.Store, KEmail, "", addr); ok != want {
			t.Errorf("%s stored %v, want %v", addr, ok, want)
		}
	}
	if !hasGap(t, env.Store, "2 more company addresses not harvested") {
		t.Error("cap gap missing")
	}
}

// MUNCHER_BOTTOMUP_MAX_PEOPLE stops the job as over budget, saying how many
// addresses were left, and a raised limit continues.
func TestGitIdentitiesPeopleBudget(t *testing.T) {
	t.Setenv(maxPeopleVar, "1")
	env := testEnv(t)
	src, _ := fixtureRepo(t, []fixCommit{
		{an: "Amy Ash", ae: "amy.ash@acme.com"}, {an: "Amy Ash", ae: "amy.ash@acme.com"},
		{an: "Ben Birch", ae: "ben.birch@acme.com"},
	})
	r := mirrorRepo(t, env, src, "github", "acme-team/x", 2, map[string]any{"scope": ScopeEmployee})
	err := runIdentities(t, env, r)
	if !errors.Is(err, engine.ErrOverBudget) || !strings.Contains(err.Error(), "1 company addresses of this repo not processed") {
		t.Fatalf("err = %v", err)
	}
	if n, _ := env.Store.MetaInt(bottomupPeopleKey); n != 1 {
		t.Errorf("people counter %d", n)
	}
	t.Setenv(maxPeopleVar, "5")
	if err := runIdentities(t, env, r); err != nil {
		t.Fatal(err)
	}
	personOwning(t, env, "ben.birch@acme.com")
	if n, _ := env.Store.MetaInt(bottomupPeopleKey); n != 2 {
		t.Errorf("people counter %d after resume", n)
	}
}

// A common name gets the lower alias weight (maybe_same_as only), a name
// used by two noreply logins ties nothing, and a handle name never ties.
func TestGitIdentitiesAliasGuards(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	src, _ := fixtureRepo(t, []fixCommit{
		{an: "John Smith", ae: "john.smith@acme.com"},
		{an: "John Smith", ae: "11+jsmith@users.noreply.github.com"},
		{an: "Ada Moss", ae: "ada.moss@acme.com"},
		{an: "Ada Moss", ae: "21+adamoss@users.noreply.github.com"},
		{an: "Ada Moss", ae: "22+ada-other@users.noreply.github.com"},
		{an: "admin", ae: "admin.user@acme.com"},
		{an: "admin", ae: "31+admin@users.noreply.github.com"},
	})
	r := mirrorRepo(t, env, src, "github", "jsmith/x", 3, map[string]any{"scope": ScopeEmployee})
	// Name search already found John Smith too often.
	co, _, _ := s.UpsertEntity(KCompany, "", "acme", "Acme Corp", nil, 0)
	coE, _ := s.Entity(co)
	pid, _, _ := ownerOrCreate(env, engine.NewOut(env, "t", coE), "john.smith@acme.com", mustName(t, "John Smith"), true, "")
	other, _, _ := s.UpsertEntity(KAccount, "github", "johnsmith99", "johnsmith99", nil, 3)
	_ = s.AddMatch(store.Match{PersonID: pid, AccountID: other, Collector: "gh_name_search", Feature: "name_exact", Value: "John Smith", Points: MNameCommon})
	if err := runIdentities(t, env, r); err != nil {
		t.Fatal(err)
	}
	a, ok := entityOf(t, s, KAccount, "github", "jsmith")
	if !ok {
		t.Fatal("jsmith alias missing")
	}
	if got, _ := pairScore(t, s, pid, a.ID); got != MNoreplyAlias-1+MNameCommon || got >= engine.Confirmed {
		t.Errorf("common name scored %v", got)
	}
	for _, login := range []string{"adamoss", "ada-other", "admin"} {
		if _, ok := entityOf(t, s, KAccount, "github", login); ok {
			t.Errorf("%s tied", login)
		}
	}
	if !hasGap(t, s, "used by more than one noreply login") {
		t.Error("ambiguity gap missing")
	}
}

// Noreply commits of a company fork's own history make contributors; its
// inherited commits do not. CODEOWNERS @logins of a company repo do too.
func TestGitIdentitiesCompanyRepo(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	src, shas := fixtureRepo(t, []fixCommit{
		{an: "Old Timer", ae: "41+oldtimer@users.noreply.github.com"},
		{an: "New Hand", ae: "42+newhand@users.noreply.github.com", files: map[string]string{".github/CODEOWNERS": "* @Owner-One @acme/security\n"}},
	})
	fork := mirrorRepo(t, env, src, "github", "acme/fork", 2, map[string]any{"scope": ScopeCompany, "fork": true, "ahead_by": 1, "ahead_shas": []any{shas[1]}})
	if err := runIdentities(t, env, fork); err != nil {
		t.Fatal(err)
	}
	if a, ok := entityOf(t, s, KAccount, "github", "newhand"); !ok {
		t.Error("own commit noreply not a contributor")
	} else if _, ok := hasFeature(t, s, a.ID, "contributor_to_company_repo"); !ok || a.Data["gh_id"] != 42.0 {
		t.Errorf("newhand: %+v", a)
	}
	if _, ok := entityOf(t, s, KAccount, "github", "oldtimer"); ok {
		t.Error("inherited noreply commit made a contributor")
	}
	// The fork's CODEOWNERS is its parent's: not read for logins.
	if _, ok := entityOf(t, s, KAccount, "github", "owner-one"); ok {
		t.Error("a fork's CODEOWNERS made a contributor")
	}
	src2, _ := fixtureRepo(t, []fixCommit{{an: "x", ae: "x@else.example", files: map[string]string{".github/CODEOWNERS": "* @Owner-One @acme/security\n"}}})
	own := mirrorRepo(t, env, src2, "github", "acme/own", 2, map[string]any{"scope": ScopeCompany})
	if err := runIdentities(t, env, own); err != nil {
		t.Fatal(err)
	}
	if a, ok := entityOf(t, s, KAccount, "github", "owner-one"); !ok {
		t.Error("CODEOWNERS login missing")
	} else if ev, ok := hasFeature(t, s, a.ID, "contributor_to_company_repo"); !ok || ev.Points != PtsContributor {
		t.Errorf("owner-one evidence %+v", ev)
	}
	if _, ok := entityOf(t, s, KAccount, "github", "acme/security"); ok {
		t.Error("team owner became an account")
	}
}

// A fork whose compare never ran ties nothing and says so.
func TestGitIdentitiesForkWithoutCompare(t *testing.T) {
	env := testEnv(t)
	src, _ := fixtureRepo(t, []fixCommit{
		{an: "Zed Ray", ae: "zed.ray@acme.com"},
		{an: "Zed Ray", ae: "55+zedray@users.noreply.github.com"},
	})
	r := mirrorRepo(t, env, src, "github", "jdoe/old-fork", 3, map[string]any{"scope": ScopeEmployee, "fork": true})
	if err := runIdentities(t, env, r); err != nil {
		t.Fatal(err)
	}
	personOwning(t, env, "zed.ray@acme.com")
	if _, ok := entityOf(t, env.Store, KAccount, "github", "zedray"); ok {
		t.Error("fork without ahead_shas tied an account")
	}
	if !hasGap(t, env.Store, "fork without its compare result") {
		t.Error("gap missing")
	}
}

func hasGap(t *testing.T, s *store.Store, sub string) bool {
	t.Helper()
	gaps, err := s.Gaps()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range gaps {
		if strings.Contains(g.Reason, sub) {
			return true
		}
	}
	return false
}

// Ten repos sharing addresses, harvested at once: one person per address,
// one email entity each (run with -race).
func TestGitIdentitiesParallel(t *testing.T) {
	env := testEnv(t)
	var repos []store.Entity
	for i := 0; i < 10; i++ {
		src, _ := fixtureRepo(t, []fixCommit{
			{an: "Jane Doe", ae: "jane.doe@acme.com"},
			{an: "Kim Park", ae: "kim.park@acme.com"},
			{an: "Jane Doe", ae: "123+janedoe@users.noreply.github.com"},
			{an: fmt.Sprintf("Own Person%c", 'a'+i), ae: fmt.Sprintf("own%d@acme.com", i)},
		})
		scope := ScopeWorkEmail
		if i%2 == 0 {
			scope = ScopeEmployee
		}
		repos = append(repos, mirrorRepo(t, env, src, "github", fmt.Sprintf("u%d/r", i), 3, map[string]any{"scope": scope}))
	}
	var wg sync.WaitGroup
	errs := make([]error, len(repos))
	for i, r := range repos {
		wg.Add(1)
		go func(i int, r store.Entity) {
			defer wg.Done()
			errs[i] = GitIdentities{}.Run(context.Background(), env, r, engine.NewOut(env, "git_identities", r))
		}(i, r)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("repo %d: %v", i, err)
		}
	}
	ps, _ := env.Store.Entities(KPerson)
	if len(ps) != 12 {
		t.Errorf("%d people, want 12", len(ps))
	}
	for _, a := range []string{"jane.doe@acme.com", "kim.park@acme.com"} {
		e, _ := entityOf(t, env.Store, KEmail, "", a)
		owners, _ := env.Store.Sources(e.ID, "has_email")
		if len(owners) != 1 {
			t.Errorf("%s owners %v", a, owners)
		}
		if c, _ := e.Data["commits"].(map[string]any); len(c) != 10 {
			t.Errorf("%s commits per repo %v", a, c)
		}
	}
	if n, _ := env.Store.MetaInt(bottomupPeopleKey); n != 12 {
		t.Errorf("people counter %d, want 12", n)
	}
}

func TestParseLogRecord(t *testing.T) {
	sha := strings.Repeat("a", 40)
	rec := strings.Join([]string{sha, "Jane", "j@acme.com", "Bob", "b@acme.com", "2024-01-01T00:00:00Z",
		"Lee <l@acme.com>\x1d Kim <k@acme.com> ", "Sam <s@acme.com>"}, "\x1f")
	c, ok := parseLogRecord(rec + "\n")
	if !ok || c.SHA != sha || c.AuthorEmail != "j@acme.com" || c.CommitterName != "Bob" || len(c.Trailers) != 3 || c.Trailers[1] != "Kim <k@acme.com>" {
		t.Errorf("%+v %v", c, ok)
	}
	for _, bad := range []string{"", "x", strings.Replace(rec, sha, "nothex", 1), rec + "\x1fextra"} {
		if _, ok := parseLogRecord(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	many := strings.Repeat("A <a@acme.com>\x1d", 200)
	c, _ = parseLogRecord(strings.Join([]string{sha, "", "", "", "", "", many, many}, "\x1f"))
	if len(c.Trailers) != maxTrailersPerCommit {
		t.Errorf("trailers %d", len(c.Trailers))
	}
}

func TestParseTrailerIdent(t *testing.T) {
	for in, want := range map[string][2]string{
		"Jane Doe <Jane.Doe@ACME.com>":       {"Jane Doe", "jane.doe@acme.com"},
		"Sam Roe <sam.roe@acme.com>>":        {"Sam Roe", "sam.roe@acme.com"},
		"\"Q Name\" <q@acme.com":             {"Q Name", "q@acme.com"},
		"bare@acme.com":                      {"", "bare@acme.com"},
		"Kim <kim.park@acme.com”>":           {"Kim", "kim.park@acme.com"},
		"Plus <jane+tag@acme.com>":           {"Plus", "jane+tag@acme.com"},
		"Odd <x> Name <real@acme.com> extra": {"Odd <x> Name", "real@acme.com"},
	} {
		n, a, ok := parseTrailerIdent(in)
		if !ok || n != want[0] || a != want[1] {
			t.Errorf("%q => %q %q %v", in, n, a, ok)
		}
	}
	for _, bad := range []string{"", "Jane Doe", "Jane <>", "<a@b@c>", "<a b@c.com>"} {
		if _, _, ok := parseTrailerIdent(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestParseTreeLine(t *testing.T) {
	oid := strings.Repeat("b", 40)
	f, ok := parseTreeLine("100644 blob " + oid + "     123\tdir/package.json")
	if !ok || f.oid != oid || f.size != 123 || f.path != "dir/package.json" {
		t.Errorf("%+v %v", f, ok)
	}
	for _, bad := range []string{"040000 tree " + oid + " -\tdir", "100644 blob " + oid + " 1", "100644 blob xyz 1\tp", "100644 blob " + oid + " -1\tp"} {
		if _, ok := parseTreeLine(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestNoreplyLogin(t *testing.T) {
	for in, want := range map[string][2]string{
		"123+JDoe@users.noreply.github.com":     {"github", "jdoe"},
		"jdoe@users.noreply.github.com":         {"github", "jdoe"},
		"4567-J.Doe_x@users.noreply.gitlab.com": {"gitlab", "j.doe_x"},
	} {
		p, l, ok := noreplyLogin(in)
		if !ok || p != want[0] || l != want[1] {
			t.Errorf("%s => %s %s %v", in, p, l, ok)
		}
	}
	for _, bad := range []string{"jdoe@users.noreply.gitlab.com", "jdoe@gitlab.com", "x@acme.com"} {
		if _, _, ok := noreplyLogin(bad); ok {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestClassifyAddress(t *testing.T) {
	h := newHarvest(testEnv(t))
	for addr, want := range map[string]addrClass{
		"jane@acme.com":                    classSeed,
		"jane@eu.acme.com":                 classSeed,
		"1+j@users.noreply.github.com":     classNoreply,
		"bo@acme-labs.io":                  classLead,
		"ops@acme.clientcorp.com":          classForeign,
		"ops@build.acme-ops.clientcorp.io": classForeign,
		"dev@corp.acme.local":              classOther,
		"x@gmail.com":                      classOther,
		"x@acmeist.com":                    classOther,
	} {
		if got := h.classify(addr); got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
}

func FuzzParseLogRecord(f *testing.F) {
	sha := strings.Repeat("c", 40)
	f.Add(strings.Join([]string{sha, "Jane", "j@acme.com", "Bob", "b@acme.com", "2024", "Lee <l@acme.com>\x1dX", "S <s@acme.com>"}, "\x1f"))
	f.Add("")
	f.Add(sha + strings.Repeat("\x1f", 7))
	f.Fuzz(func(t *testing.T, rec string) {
		c, ok := parseLogRecord(rec)
		if !ok {
			return
		}
		if !reCommitID.MatchString(c.SHA) || len(c.Trailers) > maxTrailersPerCommit {
			t.Fatalf("bad record %+v", c)
		}
		for _, tr := range c.Trailers {
			if tr == "" || strings.ContainsAny(tr, "\x1d\x1f") {
				t.Fatalf("bad trailer %q", tr)
			}
		}
	})
}

func FuzzParseTrailerIdent(f *testing.F) {
	for _, s := range []string{"Jane Doe <jane@acme.com>", "a@b.c", "<<>>", "x <y@z.com”>", "\"N\" <n@acme.com>>"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		_, addr, ok := parseTrailerIdent(v)
		if !ok {
			return
		}
		if a, ok := people.NormAddr(addr); !ok || a != addr {
			t.Fatalf("address %q is not normalized", addr)
		}
	})
}

func FuzzParseTreeLine(f *testing.F) {
	oid := strings.Repeat("d", 40)
	f.Add("100644 blob " + oid + " 12\tpackage.json")
	f.Add("160000 commit " + oid + " -\tsub")
	f.Fuzz(func(t *testing.T, l string) {
		tf, ok := parseTreeLine(l)
		if ok && (tf.size < 0 || tf.path == "" || !reCommitID.MatchString(tf.oid)) {
			t.Fatalf("bad entry %+v", tf)
		}
	})
}

// The commit and identity caps stop the read with a gap each.
func TestGitIdentitiesReadCaps(t *testing.T) {
	env := testEnv(t)
	src, _ := fixtureRepo(t, []fixCommit{
		{an: "Amy Ash", ae: "amy.ash@acme.com"},
		{an: "Ben Birch", ae: "ben.birch@acme.com"},
		{an: "Cal Cedar", ae: "cal.cedar@acme.com"},
	})
	r := mirrorRepo(t, env, src, "github", "acme-team/caps", 2, map[string]any{"scope": ScopeEmployee})
	t.Setenv(maxCommitsVar, "2")
	if err := runIdentities(t, env, r); err != nil {
		t.Fatal(err)
	}
	if !hasGap(t, env.Store, "newest 2 commits only") {
		t.Error("commit cap gap missing")
	}
	// git log lists the newest first: the oldest commit was not read.
	if _, ok := entityOf(t, env.Store, KEmail, "", "amy.ash@acme.com"); ok {
		t.Error("read past the commit cap")
	}
	t.Setenv(maxCommitsVar, "100")
	t.Setenv(maxIdentitiesVar, "1")
	if err := runIdentities(t, env, r); err != nil {
		t.Fatal(err)
	}
	if !hasGap(t, env.Store, "2 identities over the cap of 1") {
		t.Error("identity cap gap missing")
	}
}

// A blobless object store marked full (a G10 view or a pre-clone left in
// place) must not fetch a manifest blob, even when the remote is reachable
// and file:// is allowed: the manifest is reported missing as a gap.
func TestGitIdentitiesNoLazyFetchTrace(t *testing.T) {
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	env := testEnv(t)
	s := env.Store
	src, _ := fixtureRepo(t, []fixCommit{
		{an: "Ray Cole", ae: "ray.cole@acme.com", files: map[string]string{"package.json": `{"author":"Vic Hart <vic.hart@acme.com>"}`}},
	})
	git(t, src, nil, "config", "uploadpack.allowFilter", "true")
	git(t, src, nil, "config", "uploadpack.allowAnySHA1InWant", "true")
	dst := mustMirrorPath(t, env, "github", "third/lazy")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, filepath.Dir(dst), nil, "-c", "protocol.file.allow=always", "clone", "-q", "--bare", "--filter=blob:none", "file://"+src, dst)
	before := gitOut(t, dst, "count-objects", "-v")
	trace := filepath.Join(t.TempDir(), "trace")
	t.Setenv("GIT_TRACE", trace)
	id, _, _ := s.UpsertEntity(KRepo, "github", "third/lazy", "third/lazy",
		map[string]any{"scope": ScopeEmployee, "mirror": "full", "mirror_path": dst}, 3)
	e, _ := s.Entity(id)
	if err := runIdentities(t, env, e); err != nil {
		t.Fatal(err)
	}
	if after := gitOut(t, dst, "count-objects", "-v"); after != before {
		t.Errorf("objects changed:\n%s\n%s", before, after)
	}
	b, _ := os.ReadFile(trace)
	for _, w := range []string{"fetch", "upload-pack", "remote-"} {
		if strings.Contains(string(b), w) {
			t.Errorf("git trace shows %q:\n%s", w, b)
		}
	}
	if !hasGap(t, s, "blob missing from the mirror") {
		t.Error("missing manifest blob not reported")
	}
	personOwning(t, env, "ray.cole@acme.com")
}

// The per-repo cap on new addresses holds across reruns. An authors mirror
// re-queues its own git_identities job whenever a new author is allowed
// (allowAuthor resets mirrorJobsFor), so a cap counted per run would let
// every rerun harvest another batch from the same dump.
func TestGitIdentitiesNewPerRepoCapAcrossRuns(t *testing.T) {
	t.Setenv(maxNewPerRepoVar, "2")
	env := testEnv(t)
	s := env.Store
	var cs []fixCommit
	for i, n := range []string{"Amy Ash", "Ben Birch", "Cal Cedar", "Dee Dunn", "Eve Elm"} {
		for j := 0; j <= 4-i; j++ {
			cs = append(cs, fixCommit{an: n, ae: strings.ToLower(strings.ReplaceAll(n, " ", ".")) + "@acme.com"})
		}
	}
	src, _ := fixtureRepo(t, cs)
	dst := mustMirrorPath(t, env, "github", "big/authors")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, filepath.Dir(dst), nil, "clone", "-q", "--mirror", src, dst)
	id, _, _ := s.UpsertEntity(KRepo, "github", "big/authors", "big/authors",
		map[string]any{"scope": ScopeWorkEmail, "mirror": "authors", "mirror_path": dst, "mirror_authors": []any{}}, 3)
	e, _ := s.Entity(id)
	doneJobs(t, s, id, mirrorJobsFor(e)...)
	for run := 1; run <= 3; run++ {
		if err := runIdentities(t, env, e); err != nil {
			t.Fatal(err)
		}
		if run == 1 && jobState(s, "git_identities", id) != "" {
			t.Fatal("a new author did not re-queue the authors mirror's jobs")
		}
		n := 0
		for _, a := range []string{"amy.ash", "ben.birch", "cal.cedar", "dee.dunn", "eve.elm"} {
			if _, ok := entityOf(t, s, KEmail, "", a+"@acme.com"); ok {
				n++
			}
		}
		if n != 2 {
			t.Fatalf("run %d: %d addresses harvested, want 2", run, n)
		}
	}
	if !hasGap(t, s, "3 more company addresses not harvested") {
		t.Error("cap gap missing")
	}
}

// A trailing dot on the host is the DNS root, not another host (bottomup
// B.0.6): the address still counts as a seed address.
func TestGitIdentitiesTrailingDotHost(t *testing.T) {
	env := testEnv(t)
	src, _ := fixtureRepo(t, []fixCommit{
		{an: "Tia Dot", ae: "tia.dot@acme.com.", msg: "x\n\nCo-authored-by: Uma Dot <uma.dot@ACME.com.>\n"},
	})
	r := mirrorRepo(t, env, src, "github", "tdot/x", 3, map[string]any{"scope": ScopeEmployee})
	if err := runIdentities(t, env, r); err != nil {
		t.Fatal(err)
	}
	personOwning(t, env, "tia.dot@acme.com")
	personOwning(t, env, "uma.dot@acme.com")
}

// ls-tree -l prints a word for the size of a blob that is not local.
func TestParseTreeLineMissingBlob(t *testing.T) {
	oid := strings.Repeat("e", 40)
	for _, size := range []string{"BAD", "-"} {
		f, ok := parseTreeLine("100644 blob " + oid + "     " + size + "\tpackage.json")
		if !ok || !f.missing || f.size != 0 || f.path != "package.json" {
			t.Errorf("%s: %+v %v", size, f, ok)
		}
	}
	if f, ok := parseTreeLine("100644 blob " + oid + " 12\tpackage.json"); !ok || f.missing {
		t.Errorf("sized blob: %+v %v", f, ok)
	}
}

func TestNormGitAddr(t *testing.T) {
	for in, want := range map[string]string{
		"jane@acme.com.":   "jane@acme.com",
		"<Jane@ACME.com.>": "jane@acme.com",
		"jane@acme.com.”":  "jane@acme.com",
		"jane@acme.com":    "jane@acme.com",
	} {
		if got, ok := normGitAddr(in); !ok || got != want {
			t.Errorf("%q => %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"jane@acme.com..", "jane@.", "jane@", "@acme.com."} {
		if got, ok := normGitAddr(bad); ok {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}
