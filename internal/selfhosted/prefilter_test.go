package selfhosted

import (
	"net/http"
	"reflect"
	"testing"
)

func TestHints(t *testing.T) {
	cases := []struct {
		host  string
		want  []Product
		probe bool
	}{
		{"gitlab01.example.com", []Product{ProductGitLab}, true},
		{"ci2.example.com", []Product{ProductJenkins, ProductGitLab}, true},
		{"GITLAB-ci.Example.COM.", []Product{ProductGitLab, ProductJenkins}, true},
		{"git.corp.example.co.uk", []Product{ProductGitLab, ProductGitea, ProductBitbucketDC, ProductGerrit}, true},
		{"repo.example.com", []Product{ProductGitLab, ProductGitea, ProductBitbucketDC, ProductGerrit, ProductNexus, ProductArtifactory}, true},
		{"sonar.example.com:8443", []Product{ProductSonarQube}, true},
		{"forgejo.example.com", []Product{ProductGitea, ProductGogs}, true},
		{"city.example.com", nil, false},
		{"decode.example.com", nil, false},
		{"circle-api.example.com", nil, false},
		{"repository-of-docs.example.com", []Product{ProductNexus, ProductArtifactory}, true},
		{"example.com", nil, false},
		{"www.example.com", nil, false},
		{"123.example.com", nil, false},
	}
	for _, c := range cases {
		h := Hints(c.host)
		if !reflect.DeepEqual(h.Products, c.want) || h.Probe() != c.probe {
			t.Errorf("Hints(%q) = %v probe=%v, want %v %v", c.host, h.Products, h.Probe(), c.want, c.probe)
		}
	}
	dev := Hints("dev-tools.example.com")
	if !dev.Generic || len(dev.Products) != len(genericHints) {
		t.Errorf("generic host: %+v", dev)
	}
	nexusDev := Hints("nexus.dev.example.com")
	if nexusDev.Products[0] != ProductNexus || !nexusDev.Generic {
		t.Errorf("specific hints come before generic ones: %v", nexusDev.Products)
	}
}

func TestDotGitCandidate(t *testing.T) {
	for host, want := range map[string]bool{
		"example.com": true, "www.example.com": true, "git.example.com": true,
		"blog.example.com": false, "www.blog.example.com": false,
	} {
		if got := DotGitCandidate(host); got != want {
			t.Errorf("DotGitCandidate(%q) = %v", host, got)
		}
	}
}

// run drives NextStep with canned answers, the way Identify does.
func runPlan(root Root, hints []Product, answer func(Step) Confirm) []Step {
	var done []Done
	var steps []Step
	for {
		s, ok := NextStep(root, hints, done)
		if !ok {
			return steps
		}
		steps = append(steps, s)
		done = append(done, Done{Step: s, Result: answer(s)})
	}
}

func paths(steps []Step) []string {
	var out []string
	for _, s := range steps {
		out = append(out, s.Path)
	}
	return out
}

func TestNextStep(t *testing.T) {
	miss := func(Step) Confirm { return no() }
	hit := func(s Step) Confirm { return yes(s.Product, "1", StateUnknown) }
	cases := []struct {
		name   string
		root   Root
		hints  []Product
		answer func(Step) Confirm
		want   []string
	}{
		{"gitlab matched: confirm then state", Root{Matched: true, Product: ProductGitLab}, nil, hit,
			[]string{"/-/manifest.json", "/api/v4/projects?per_page=1&simple=true"}},
		{"old gitlab: manifest misses, version endpoint", Root{Matched: true, Product: ProductGitLab}, nil, func(s Step) Confirm {
			if s.Path == "/-/manifest.json" {
				return no()
			}
			return yes(ProductGitLab, "", StateUnknown)
		}, []string{"/-/manifest.json", "/api/v4/version"}},
		{"jenkins: header is enough", Root{Matched: true, Product: ProductJenkins}, nil, hit, nil},
		{"blocked: nothing", Root{Matched: true, State: StateBlocked}, []Product{ProductGitLab}, hit, nil},
		{"no match: first hint hits", Root{}, []Product{ProductJenkins, ProductGitLab}, func(s Step) Confirm {
			if s.Product == ProductJenkins {
				return yes(ProductJenkins, "2", StateLoginRequired)
			}
			return no()
		}, []string{"/login"}},
		{"no match: second hint", Root{}, []Product{ProductSonarQube, ProductNexus, ProductArtifactory}, miss,
			[]string{"/api/system/status", "/service/rest/v1/status"}},
		{"gogs confirm proves state", Root{Matched: true, Product: ProductGogs}, nil, func(Step) Confirm {
			return yes(ProductGogs, "", StateOpen)
		}, []string{"/api/v1/repos/search?limit=1"}},
		{"nexus2 legacy: confirm only", Root{Matched: true, Product: ProductNexus, Nexus2: true}, nil, hit,
			[]string{"/service/local/status"}},
		{"sonar under context path", Root{Matched: true, Product: ProductSonarQube, SonarPrefix: "/sonarqube"}, nil, hit,
			[]string{"/sonarqube/api/system/status", "/sonarqube/api/components/search?qualifiers=TRK&ps=1"}},
		{"unverified marker unconfirmed: stop", Root{Matched: true, Product: ProductGerrit}, nil, miss,
			[]string{"/config/server/version"}},
		{"no hints, no match", Root{}, nil, hit, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := paths(runPlan(c.root, c.hints, c.answer))
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("steps = %v, want %v", got, c.want)
			}
			if len(got) > MaxProbeSteps {
				t.Fatalf("%d steps after R1, budget is %d", len(got), MaxProbeSteps)
			}
		})
	}
}

func TestStepReadStates(t *testing.T) {
	s, _ := stateStep(ProductGitLab, Root{})
	if c := s.Read(200, nil, []byte(`[]`)); c.State != StateEmpty {
		t.Errorf("gitlab [] = %q", c.State)
	}
	if c := s.Read(302, hdr("Location", "https://sso.example.invalid/"), nil); c.State != StateLoginRequired {
		t.Errorf("gitlab sso = %q", c.State)
	}
	g, _ := stateStep(ProductGitea, Root{})
	if c := g.Read(403, nil, readTestdata(t, "gitea_403_signin_required.SOURCE.json")); c.State != StateLoginRequired {
		t.Errorf("gitea sign-in = %q", c.State)
	}
	if c := g.Read(200, nil, readTestdata(t, "gitea_repos_search.SYNTHETIC.json")); c.State != StateOpen {
		t.Errorf("gitea open = %q", c.State)
	}
	if c := (Step{}).Read(http.StatusOK, nil, nil); c.OK {
		t.Error("an empty step proves nothing")
	}
}
