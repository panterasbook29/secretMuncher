package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

func armor(packets ...[]byte) string {
	var b []byte
	for _, p := range packets {
		b = append(b, p...)
	}
	return "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: test\n\n" + base64.StdEncoding.EncodeToString(b) + "\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n"
}

func uidPacket(uid string) []byte { return append([]byte{0xC0 | 13, byte(len(uid))}, uid...) }

func TestGPGUserIDs(t *testing.T) {
	oldKey := []byte{0x80 | 6<<2 | 1, 0, 3, 4, 1, 2} // old-format public key packet, 2-byte length
	got := GPGUserIDs([]byte(armor(oldKey, uidPacket("Jane Doe <jane.doe@acme.com>"), uidPacket("Jane <jane@home.example>"))))
	if len(got) != 2 || got[0] != "Jane Doe <jane.doe@acme.com>" {
		t.Fatalf("uids = %q", got)
	}
	if GPGUserIDs([]byte("This user hasn't uploaded any GPG keys.")) != nil {
		t.Error("no key should give no uids")
	}
}

func TestEmployerAndLinks(t *testing.T) {
	orgs := map[string]bool{"acmecorp": true}
	for in, want := range map[string][2]bool{
		"@AcmeCorp": {true, false}, "Acme Corp, Inc.": {true, false}, "Globex": {false, true},
		"ex-@acmecorp, now @globex": {true, false}, "": {false, false},
	} {
		if o, x := Employer("Acme Corp", orgs, in); o != want[0] || x != want[1] {
			t.Errorf("Employer(%q) = %v,%v", in, o, x)
		}
	}
	for in, want := range map[string]string{
		"https://www.linkedin.com/in/kim-park-1/":   "linkedin:kim-park-1",
		"twitter.com/janedoe":                       "x:janedoe",
		"https://github.com/jdoe-dev":               "github:jdoe-dev",
		"https://bsky.app/profile/jane.bsky.social": "bluesky:jane.bsky.social",
	} {
		p, h, ok := ProfileLink(in)
		if !ok || p+":"+h != want {
			t.Errorf("ProfileLink(%q) = %s:%s %v", in, p, h, ok)
		}
	}
	if _, _, ok := ProfileLink("https://github.com/acme/repo"); ok {
		t.Error("repo URL is not a profile")
	}
}

func TestPairScoreNameOnlyCap(t *testing.T) {
	ms := []store.Match{
		{Feature: "name_exact", Points: 2}, {Feature: "name_exact", Points: 1},
		{Feature: "username_matches_name", Points: 1}, {Feature: "username_is_email_local", Points: 2},
	}
	if p, _ := PairScore(ms); p != NameOnlyMatchCap {
		t.Errorf("name-only pair = %g, want cap %d", p, NameOnlyMatchCap)
	}
	ms = append(ms, store.Match{Feature: "profile_names_employer", Points: 4})
	if p, _ := PairScore(ms); p != 9 {
		t.Errorf("with employer = %g, want 9", p)
	}
}

// fakeIdentityWeb serves GitHub API, github.com .gpg, Gravatar and GitLab routes.
func fakeIdentityWeb(t *testing.T) *httptest.Server {
	t.Helper()
	hash := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	gpg := armor(uidPacket("Jane Doe <jane.doe@acme.com>"))
	routes := map[string]any{
		"/users/jdoe-dev":                      map[string]any{"login": "jdoe-dev", "type": "User", "name": "Jane Doe", "company": "@AcmeCorp"},
		"/users/jdoe-dev/social_accounts":      []any{},
		"/users/kpark":                         map[string]any{"login": "kpark", "type": "User", "name": "Kim Park", "location": "Berlin"},
		"/users/kpark/social_accounts":         []any{map[string]any{"provider": "linkedin", "url": "https://www.linkedin.com/in/kim-park-1"}},
		"/users/kimpark-other":                 map[string]any{"login": "kimpark-other", "type": "User", "name": "Kim Park", "company": "Globex"},
		"/users/kimpark-other/social_accounts": []any{},
		"/gravatar/profiles/" + hash("jane.doe@acme.com"): map[string]any{
			"display_name": "Jane Doe", "profile_url": "https://gravatar.com/janedoe",
			"verified_accounts": []any{map[string]any{"service_type": "github", "url": "https://github.com/jdoe-dev"}},
		},
		"/api/v4/users/1": map[string]any{"username": "jdoe-dev", "name": "Jane Doe", "web_url": "https://gitlab.com/jdoe-dev", "organization": "Acme Corp"},
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Ratelimit-Remaining", "4999")
		q := r.URL.Query().Get("q")
		var v any
		switch {
		case r.URL.Path == "/search/commits" && q == "author-email:jane.doe@acme.com":
			v = map[string]any{"total_count": 1, "items": []any{map[string]any{
				"html_url":   "https://github.com/jdoe-dev/dotfiles/commit/1",
				"author":     map[string]any{"login": "jdoe-dev", "type": "User"},
				"commit":     map[string]any{"author": map[string]any{"name": "Jane Doe", "email": "jane.doe@acme.com"}},
				"repository": map[string]any{"full_name": "jdoe-dev/dotfiles"},
			}}}
		case r.URL.Path == "/search/commits":
			v = map[string]any{"total_count": 0, "items": []any{}}
		case r.URL.Path == "/search/users" && strings.Contains(q, `fullname:"Kim Park"`):
			v = map[string]any{"total_count": 2, "items": []any{map[string]any{"login": "kpark"}, map[string]any{"login": "kimpark-other"}}}
		case r.URL.Path == "/search/users":
			v = map[string]any{"total_count": 0, "items": []any{}}
		case r.URL.Path == "/web/jdoe-dev.gpg":
			io.WriteString(w, gpg)
			return
		case r.URL.Path == "/api/v4/users" && r.URL.Query().Get("username") == "jdoe-dev":
			v = []any{map[string]any{"id": 1, "username": "jdoe-dev"}}
		case r.URL.Path == "/api/v4/users":
			v = []any{}
		default:
			var ok bool
			if v, ok = routes[r.URL.Path]; !ok {
				w.WriteHeader(404)
				io.WriteString(w, `{"message":"Not Found"}`)
				return
			}
		}
		json.NewEncoder(w).Encode(v)
	}))
}

func TestIdentityResolution(t *testing.T) {
	srv := fakeIdentityWeb(t)
	defer srv.Close()
	oldWeb, oldGrav, oldForges := GitHubWeb, GravatarBase, ForgeBases
	GitHubWeb, GravatarBase = srv.URL+"/web/", srv.URL+"/gravatar"
	ForgeBases.GitLab, ForgeBases.HuggingFace, ForgeBases.Codeberg = srv.URL, srv.URL+"/hf", srv.URL+"/cb"
	defer func() { GitHubWeb, GravatarBase, ForgeBases = oldWeb, oldGrav, oldForges }()

	t.Setenv("GITLAB_TOKEN", "test")
	env := testEnv(t)
	s := env.Store
	env.HTTP = fetch.New("")
	env.HTTP.MinInterval = 0
	env.GitHub = github.New(env.HTTP, []string{"t"})
	env.GitHub.BaseURL = srv.URL
	env.GitHub.Spacing = map[string]time.Duration{}
	env.Log = slog.New(slog.NewTextHandler(io.Discard, nil))

	seed := store.Entity{Depth: 0}
	o := engine.NewOut(env, "seed", seed)
	org, _ := o.Entity(KOrg, "github", "acmecorp", "AcmeCorp", nil)
	_ = o.Evidence(org, "verified_domain", "acme.com", PtsVerifiedDomain, "")
	jane, _ := o.Entity(KPerson, "", "jane doe", "Jane Doe", map[string]any{"first": "jane", "last": "doe"})
	_ = o.Evidence(jane, "commit_email_on_company_domain", "jane.doe@acme.com", PtsCommitCompanyEmail, "")
	if _, err := linkEmail(o, jane, "jane.doe@acme.com", nil); err != nil {
		t.Fatal(err)
	}
	je, _ := s.Lookup(KEmail, "", "jane.doe@acme.com")
	_ = o.Evidence(je, "commit_email_on_company_domain", "acme/api", PtsCommitCompanyEmail, "")
	kim, _ := o.Entity(KPerson, "", "kim park", "Kim Park", map[string]any{"first": "kim", "last": "park"})
	_ = o.Evidence(kim, "record_company_email", "x", PtsRecordCompanyEmail, "")
	if _, err := linkAccount(o, kim, "linkedin", "kim-park-1", "profile"); err != nil {
		t.Fatal(err)
	}

	en := &engine.Engine{
		Env:        env,
		Collectors: []engine.Collector{GHUserProfile{}, GHCommitEmail{}, Gravatar{}, GHNameSearch{}, OtherForges{}},
		Finalizers: []engine.Finalizer{ResolveIdentities},
		Opts:       engine.Options{MaxRounds: 12, MaxDepth: 8, Concurrency: 2, MaxAttempts: 2},
	}
	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if failed, _ := s.FailedJobs(); len(failed) != 0 {
		t.Fatalf("failed jobs: %+v", failed)
	}
	linked := func(pid int64, platform, key string) string {
		aid, _ := s.Lookup(KAccount, platform, key)
		for _, rel := range []string{"same_as", "maybe_same_as"} {
			if ns, _ := s.Neighbors(pid, rel); contains(ns, aid) {
				return rel
			}
		}
		return ""
	}
	if got := linked(jane, "github", "jdoe-dev"); got != "same_as" {
		t.Errorf("jane -> github:jdoe-dev = %q", got)
	}
	if got := linked(kim, "github", "kpark"); got != "same_as" {
		t.Errorf("kim -> github:kpark = %q", got)
	}
	if got := linked(kim, "github", "kimpark-other"); got != "" {
		t.Errorf("kim -> github:kimpark-other = %q (name only, should not link)", got)
	}
	if got := linked(jane, "gitlab", "jdoe-dev"); got != "same_as" {
		t.Errorf("jane -> gitlab:jdoe-dev = %q", got)
	}
	kp, _ := s.Lookup(KAccount, "github", "kpark")
	if e, _ := s.Entity(kp); e.Points < engine.Probable {
		t.Errorf("kpark should inherit Kim's employment score, got %g", e.Points)
	}
	jd, _ := s.Lookup(KAccount, "github", "jdoe-dev")
	if e, _ := s.Entity(jd); e.Points < engine.Confirmed {
		t.Errorf("jdoe-dev should be confirmed, got %g", e.Points)
	}
	if rid, _ := s.Lookup(KRepo, "github", "jdoe-dev/dotfiles"); rid == 0 {
		t.Error("repo from the commit search was not recorded")
	} else if e, _ := s.Entity(rid); e.Points >= engine.Probable {
		t.Errorf("employee repo should not be auto-expanded yet, got %g", e.Points)
	}
	// A second resolve pass changes nothing.
	if n, err := ResolveIdentities(context.Background(), env); err != nil || n != 0 {
		t.Errorf("resolve not idempotent: %d %v", n, err)
	}
}

func TestEmployerAcronym(t *testing.T) {
	base := EmployerInput{Company: "Stone Ridge Information Security", Domains: []string{"stoneridgeinfosec.com"}, Orgs: map[string]bool{}}
	for _, c := range []struct {
		field             string
		bio, corroborated bool
		ours, other       bool
	}{
		{"SRIS", false, true, true, false},   // acronym + independent tie
		{"SRIS", false, false, false, false}, // acronym alone: neutral, not "other"
		{"Ethical Hacker / InternAdmin-SRIS", true, true, true, false},
		{"SRIS SOC class grad", true, true, false, false}, // student, not staff
		{"stoneridgeinfosec", false, false, true, false},  // domain label is strong
		{"Globex", false, true, false, true},
		{"Pentester", true, true, false, false}, // a bio without a company token is not "other"
	} {
		in := base
		in.Field, in.Bio, in.Corroborated = c.field, c.bio, c.corroborated
		if o, x := EmployerOf(in); o != c.ours || x != c.other {
			t.Errorf("EmployerOf(%q bio=%v corr=%v) = %v,%v want %v,%v", c.field, c.bio, c.corroborated, o, x, c.ours, c.other)
		}
	}
}

func TestSharedRepoLinks(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	pid, _, _ := s.UpsertEntity(KPerson, "", "jane doe", "Jane Doe", nil, 1)
	eid, _, _ := s.UpsertEntity(KEmail, "", "jane@acme.com", "jane@acme.com", map[string]any{"commits": map[string]any{"acme/app": 5, "acme/lib": 2}}, 1)
	_ = s.AddEdge(pid, eid, "has_email")
	add := func(login string, repos ...string) int64 {
		aid, _, _ := s.UpsertEntity(KAccount, "github", login, login, map[string]any{"exists": true, "gh_type": "User"}, 2)
		for _, r := range repos {
			_ = s.AddEvidence(store.Evidence{EntityID: aid, Collector: "gh_contributors", Feature: "contributor_to_company_repo", Value: r, Points: 3})
		}
		_ = s.AddMatch(store.Match{PersonID: pid, AccountID: aid, Collector: "test", Feature: "name_exact", Value: "Jane Doe", Points: MNameRare})
		return aid
	}
	coworker := add("jd-hacks", "acme/app", "acme/lib") // works where jane@ committed
	namesake := add("janedoe", "acme/app")              // one shared repo is not enough
	owner := add("jdoe-dev")
	// jdoe-dev owns a non-fork repo with jane@ commits; a fork would not count.
	for key, fork := range map[string]bool{"jdoe-dev/tool": false, "janedoe/fork": true} {
		rid, _, _ := s.UpsertEntity(KRepo, "github", key, key, map[string]any{"fork": fork}, 2)
		_ = s.AddEvidence(store.Evidence{EntityID: rid, Collector: "gh_commit_email", Feature: "employee_commit_with_company_email", Value: "jane@acme.com", Points: 2})
	}
	n, err := SharedRepoLinks(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("%d new links, want 2", n)
	}
	for aid, want := range map[int64]float64{coworker: 8, namesake: 2, owner: 8} {
		ms, _ := s.Matches(pid, aid)
		if got, _ := PairScore(ms); got != want {
			t.Errorf("account %d: pair score %v, want %v", aid, got, want)
		}
	}
	if n, _ := SharedRepoLinks(context.Background(), env); n != 0 {
		t.Errorf("second pass changed %d, want 0 (idempotent)", n)
	}
}

func TestOrgPromotion(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	org := func(login string) int64 {
		id, _, _ := s.UpsertEntity(KOrg, "github", login, login, map[string]any{"gh_type": "Organization"}, 1)
		_ = s.AddEvidence(store.Evidence{EntityID: id, Collector: "gh_org_search", Feature: "search_hit", Value: "acme", Points: 0})
		return id
	}
	repo := func(key string, fork bool, email string) {
		id, _, _ := s.UpsertEntity(KRepo, "github", key, key, map[string]any{"fork": fork}, 2)
		_ = s.AddEvidence(store.Evidence{EntityID: id, Collector: "gh_commit_email", Feature: "employee_commit_with_company_email", Value: email, Points: 2})
	}
	email := func(addr string, data map[string]any) { _, _, _ = s.UpsertEntity(KEmail, "", addr, addr, data, 1) }
	email("jane@acme.com", nil)
	email("info@acme.com", map[string]any{"role_address": true})
	email("j.doe@acme.com", map[string]any{"generated": true})

	team := org("acme-soc")        // non-fork repo with a real address: promoted
	forks := org("acme-forks")     // only a fork: not promoted
	roles := org("acme-community") // only a role mailbox and a guessed address: not promoted
	repo("acme-soc/triage", false, "jane@acme.com")
	repo("acme-soc/other", false, "jane@acme.com")
	repo("acme-forks/app", true, "jane@acme.com")
	repo("acme-community/site", false, "info@acme.com")
	repo("acme-community/x", false, "j.doe@acme.com")

	n, err := OrgPromotion(context.Background(), env)
	if err != nil || n != 1 {
		t.Fatalf("promoted %d (%v), want 1", n, err)
	}
	for id, want := range map[int64]float64{team: engine.Probable, forks: 0, roles: 0} {
		if e, _ := s.Entity(id); e.Points != want {
			t.Errorf("%s: %v points, want %v", e.Key, e.Points, want)
		}
	}
	if n, _ := OrgPromotion(context.Background(), env); n != 0 {
		t.Errorf("second pass promoted %d, want 0", n)
	}
}

// Copies (re-uploads of a mirrored repo) never link accounts or promote orgs,
// and a common name needs both shared-repo signals for same_as.
func TestSharedReposIgnoreCopies(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	pid, _, _ := s.UpsertEntity(KPerson, "", "john smith", "John Smith", nil, 1)
	eid, _, _ := s.UpsertEntity(KEmail, "", "jsmith@acme.com", "jsmith@acme.com", nil, 1)
	_ = s.AddEdge(pid, eid, "has_email")
	repo := func(key string, data map[string]any) {
		data["fork"] = false
		id, _, _ := s.UpsertEntity(KRepo, "github", key, key, data, 2)
		_ = s.AddEvidence(store.Evidence{EntityID: id, Collector: "gh_commit_email", Feature: "employee_commit_with_company_email", Value: "jsmith@acme.com", Points: 2})
	}
	repo("acme/tool", map[string]any{"scope": ScopeCompany, "mirror": "full", "work_shas": map[string]any{"s1": true}})
	repo("jsmith-dev/tool", map[string]any{"work_shas": map[string]any{"s1": true}}) // re-upload, not yet marked
	repo("acme-class/tool", map[string]any{"copy_of": "acme/tool"})
	repo("jsmith2/own", map[string]any{"work_shas": map[string]any{"s9": true}}) // own work
	acct := func(login string, common bool) int64 {
		aid, _, _ := s.UpsertEntity(KAccount, "github", login, login, map[string]any{"exists": true, "gh_type": "User"}, 2)
		pts := float64(MNameRare)
		if common {
			pts = MNameCommon
		}
		_ = s.AddMatch(store.Match{PersonID: pid, AccountID: aid, Collector: "gh_name_search", Feature: "name_exact", Value: "John Smith", Points: pts})
		return aid
	}
	reupload := acct("jsmith-dev", false)
	commonOwn := acct("jsmith2", true)
	if _, err := SharedRepoLinks(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	for aid, want := range map[int64]float64{reupload: 2, commonOwn: 1 + MSharedRepos - 1} {
		ms, _ := s.Matches(pid, aid)
		if got, _ := PairScore(ms); got != want {
			t.Errorf("account %d: %v, want %v", aid, got, want)
		}
	}
	oid, _, _ := s.UpsertEntity(KOrg, "github", "acme-class", "acme-class", map[string]any{"gh_type": "Organization"}, 1)
	_ = s.AddEvidence(store.Evidence{EntityID: oid, Collector: "gh_org_search", Feature: "search_hit", Value: "acme", Points: 0})
	if n, _ := OrgPromotion(context.Background(), env); n != 0 {
		t.Errorf("org promoted by a copy")
	}
}

// The copy test has a direction: a third party's re-upload never makes the
// original a copy, whichever was mirrored first; a re-upload of a company repo
// is a copy even when its commit list was capped.
func TestCopyDirection(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	repo := func(key string, data map[string]any) store.Entity {
		id, _, _ := s.UpsertEntity(KRepo, "github", key, key, data, 2)
		e, _ := s.Entity(id)
		return e
	}
	shas := map[string]any{"s1": true, "s2": true}
	orig := repo("jsmith/tool", map[string]any{"scope": ScopeWorkEmail, "mirror": "full", "work_shas": shas})
	reup := repo("someone/tool", map[string]any{"scope": ScopeWorkEmail, "mirror": "full", "work_shas": shas})
	marked := repo("other/tool", map[string]any{"scope": ScopeWorkEmail, "mirror": "skipped", "copy_of": "jsmith/tool"})
	repo("acme/labs", map[string]any{"scope": ScopeCompany, "mirror": "full", "work_shas": map[string]any{"c1": true, "c2": true}})
	capped := repo("acme-class/labs", map[string]any{"scope": ScopeWorkEmail, "work_shas": map[string]any{"c1": true}, "work_shas_capped": true})
	// A fork is never the original of its parent.
	team := repo("acme-soc/hunting", map[string]any{"scope": ScopeWorkEmail, "work_shas": map[string]any{"h1": true}})
	repo("jdoe/hunting", map[string]any{"scope": ScopeEmployee, "fork": true, "work_shas": map[string]any{"h1": true}})
	// Two employee repos never make each other copies.
	empA := repo("jdoe/tool2", map[string]any{"scope": ScopeEmployee, "work_shas": map[string]any{"e1": true}})
	empB := repo("asmith/tool2", map[string]any{"scope": ScopeEmployee, "work_shas": map[string]any{"e1": true}})
	// Same rank: the repo created later on GitHub is the copy.
	older := repo("acme-team/labs2", map[string]any{"scope": ScopeWorkEmail, "created_at": "2021-03-01T00:00:00Z", "work_shas": map[string]any{"l1": true}})
	newer := repo("acme-class/labs2", map[string]any{"scope": ScopeWorkEmail, "created_at": "2025-09-01T00:00:00Z", "work_shas": map[string]any{"l1": true}})
	for _, c := range []struct {
		e    store.Entity
		want bool
	}{{orig, false}, {reup, false}, {marked, false}, {capped, true}, {team, false}, {empA, false}, {empB, false}, {older, false}, {newer, true}} {
		if got, err := isCopyRepo(s, c.e); err != nil || got != c.want {
			t.Errorf("%s: copy %v (%v), want %v", c.e.Key, got, err, c.want)
		}
	}
}

func TestBestNameSkipsPlaceholders(t *testing.T) {
	if got := bestName(map[string]int{"Your Name": 40, "Jane Doe": 2}); got != "Jane Doe" {
		t.Errorf("bestName = %q, want the real name", got)
	}
	if got := bestName(map[string]int{"Your Name": 3}); got != "Your Name" {
		t.Errorf("bestName with only a placeholder = %q", got)
	}
	if got := bestName(map[string]int{"jdoe": 1, "Jane Doe": 5}); got != "Jane Doe" {
		t.Errorf("bestName = %q, want the most used", got)
	}
}
