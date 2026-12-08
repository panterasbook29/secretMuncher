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
	ForgeBases.GitLab, ForgeBases.HuggingFace = srv.URL, srv.URL+"/hf"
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
