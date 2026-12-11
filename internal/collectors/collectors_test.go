package collectors

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/run"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

func TestClassifyLink(t *testing.T) {
	cases := map[string]Link{
		"https://www.linkedin.com/company/acme-corp/": {"social", "linkedin", "acme-corp"},
		"https://twitter.com/AcmeCorp":                {"social", "x", "acmecorp"},
		"https://x.com/acmecorp?lang=en":              {"social", "x", "acmecorp"},
		"https://github.com/Acme-Labs/widget":         {"org", "github", "acme-labs"},
		"https://github.com/orgs/acme/people":         {"org", "github", "acme"},
		"https://acme.github.io/docs":                 {"org", "github", "acme"},
		"https://gitlab.com/acme-group/sub/project":   {"org", "gitlab", "acme-group"},
		"https://www.youtube.com/@AcmeTV":             {"social", "youtube", "@acmetv"},
		"https://bsky.app/profile/acme.com":           {"social", "bluesky", "acme.com"},
		"https://hub.docker.com/u/acme":               {"org", "dockerhub", "acme"},
		"https://huggingface.co/acme-ai":              {"org", "huggingface", "acme-ai"},
	}
	for in, want := range cases {
		got, ok := ClassifyLink(in)
		if !ok || got != want {
			t.Errorf("ClassifyLink(%q) = %+v,%v want %+v", in, got, ok, want)
		}
	}
	for _, in := range []string{
		"https://twitter.com/intent/tweet?text=x", "https://www.facebook.com/sharer/sharer.php?u=x",
		"https://github.com/features/actions", "https://github.com/login", "https://example.com/acme",
		"https://www.linkedin.com/in/jane-doe",
	} {
		if l, ok := ClassifyLink(in); ok {
			t.Errorf("ClassifyLink(%q) should be ignored, got %+v", in, l)
		}
	}
}

// fakeGitHub serves a tiny GitHub: one real org with a verified domain, one
// same-name org in another country, and a user.
func fakeGitHub(t *testing.T) *httptest.Server {
	t.Helper()
	routes := map[string]any{
		"/search/users": map[string]any{"total_count": 2, "incomplete_results": false, "items": []any{
			map[string]any{"login": "AcmeCorp", "type": "Organization"},
			map[string]any{"login": "acme-gmbh", "type": "Organization"},
		}},
		"/users/AcmeCorp":  map[string]any{"login": "AcmeCorp", "type": "Organization"},
		"/users/acmecorp":  map[string]any{"login": "AcmeCorp", "type": "Organization"},
		"/orgs/acmecorp":   map[string]any{"login": "AcmeCorp", "type": "Organization", "name": "Acme Corp", "blog": "https://www.acme.com", "is_verified": true},
		"/users/acme-gmbh": map[string]any{"login": "acme-gmbh", "type": "Organization"},
		"/orgs/acme-gmbh":  map[string]any{"login": "acme-gmbh", "type": "Organization", "name": "Acme GmbH", "blog": "https://acme.de", "is_verified": true},
		"/orgs/acmecorp/repos": []any{
			map[string]any{"full_name": "AcmeCorp/api", "fork": false, "size": 120},
			map[string]any{"full_name": "AcmeCorp/infra", "fork": false, "size": 40},
		},
		"/orgs/acmecorp/public_members": []any{map[string]any{"login": "jdoe"}},
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Ratelimit-Resource", "core")
		w.Header().Set("X-Ratelimit-Remaining", "4999")
		v, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(404)
			io.WriteString(w, `{"message":"Not Found"}`)
			return
		}
		json.NewEncoder(w).Encode(v)
	}))
}

func TestEngineGitHubFootprint(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()
	dir := t.TempDir()
	d, err := run.Create(filepath.Join(dir, "r"), run.Config{Company: "Acme Corp", Domains: []string{"acme.com"}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(d.DB())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, _, err := s.UpsertEntity(KCompany, "", "acme", "Acme Corp", map[string]any{"seed": true}, 0); err != nil {
		t.Fatal(err)
	}
	h := fetch.New(d.Raw())
	h.MinInterval = 0
	gh := github.New(h, []string{"test-token"})
	gh.BaseURL = srv.URL
	en := &engine.Engine{
		Env:        &engine.Env{Run: d, Store: s, HTTP: h, GitHub: gh, Log: slog.New(slog.NewTextHandler(io.Discard, nil))},
		Collectors: []engine.Collector{Variants{}, GHOrgSearch{}, GHOwnerProfile{}, GHOwnerRepos{}},
		Opts:       engine.Options{MaxRounds: 6, MaxDepth: 4, Concurrency: 2, MaxAttempts: 2},
	}
	// Search pacing is 2.1s per call in production; keep the test quick.
	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	orgs, _ := s.Entities(KOrg)
	pts := map[string]float64{}
	for _, o := range orgs {
		pts[o.Key] = o.Points
	}
	if pts["acmecorp"] < engine.Confirmed {
		t.Errorf("acmecorp should be confirmed, got %g", pts["acmecorp"])
	}
	if pts["acme-gmbh"] >= engine.Possible {
		t.Errorf("acme-gmbh (verified for another domain) should stay low, got %g", pts["acme-gmbh"])
	}
	repos, _ := s.Entities(KRepo)
	if len(repos) != 2 {
		t.Errorf("want 2 repos from the confirmed org only, got %d", len(repos))
	}
	accts, _ := s.Entities(KAccount)
	if len(accts) != 1 || accts[0].Key != "jdoe" || accts[0].Points != PtsOrgMember {
		t.Errorf("accounts = %+v", accts)
	}
	failed, _ := s.FailedJobs()
	if len(failed) != 0 {
		t.Errorf("unexpected failed jobs: %+v", failed)
	}
}

func TestATSParsers(t *testing.T) {
	gh := `{"jobs":[{"title":"SRE","content":"&lt;p&gt;We run Terraform on AWS. VPN at https://vpn.acme.com&lt;/p&gt;","departments":[{"name":"Eng"}]}]}`
	p := parseGreenhouse([]byte(gh))
	if len(p) != 1 || !strings.Contains(strings.ToLower(p[0].Text), "terraform") || strings.Contains(p[0].Text, "<p>") {
		t.Fatalf("greenhouse parse = %+v", p)
	}
	if len(parseLever([]byte(`[{"text":"Dev","descriptionPlain":"go","categories":{"team":"Eng"}}]`))) != 1 {
		t.Error("lever parse")
	}
	if len(parseAshby([]byte(`{"jobs":[{"title":"Dev","department":"Eng","descriptionPlain":"x"}]}`))) != 1 {
		t.Error("ashby parse")
	}
}

type fakeRegistered struct{ name string }

func (f fakeRegistered) Name() string                         { return f.name }
func (fakeRegistered) Accepts(*engine.Env, store.Entity) bool { return false }
func (fakeRegistered) Run(context.Context, *engine.Env, store.Entity, *engine.Out) error {
	return nil
}

// Registered collectors come after the core ones, sorted by name, and the core
// order is untouched.
func TestRegisterOrder(t *testing.T) {
	saved := extra
	defer func() { extra = saved }()
	extra = nil
	core := len(All())
	register(fakeRegistered{"zz_b"}, fakeRegistered{"zz_a"})
	all := All()
	if len(all) != core+2 || all[core].Name() != "zz_a" || all[core+1].Name() != "zz_b" {
		t.Fatalf("registered collectors out of order: %v", all[core:])
	}
	if all[0].Name() != "variants" || all[core-1].Name() != "gh_code_search" {
		t.Fatalf("core order changed: first %q, last core %q", all[0].Name(), all[core-1].Name())
	}
	seen := map[string]bool{}
	for _, c := range all {
		if seen[c.Name()] {
			t.Fatalf("duplicate collector name %q", c.Name())
		}
		seen[c.Name()] = true
	}
}
