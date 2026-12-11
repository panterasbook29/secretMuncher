package selfhosted

import (
	"encoding/json"
	"net/http"
)

// MaxProbeSteps is the number of requests after R1 (SPEC 2: three requests in
// all to identify a service, plus one for the http:// fallback of R1).
const MaxProbeSteps = 2

// Step is one planned request after R1.
type Step struct {
	Product Product
	Path    string // path and query on the probed origin
	Accept  string
	State   bool // a state request rather than a confirm request
	read    ConfirmFunc
}

// Read parses the response to the step.
func (s Step) Read(status int, h http.Header, body []byte) Confirm {
	if s.read == nil {
		return no()
	}
	return s.read(status, h, body)
}

// Done is a step that was sent, with what it proved.
type Done struct {
	Step   Step
	Result Confirm
}

const acceptJSON = "application/json"

func confirmStep(p Product, root Root) Step {
	s := Step{Product: p, Accept: acceptJSON}
	switch p {
	case ProductGitLab:
		s.Path, s.read = "/-/manifest.json", ConfirmGitLab
	case ProductGitea, ProductForgejo:
		s.Path, s.read = "/api/v1/version", ConfirmGitea
	case ProductGogs:
		s.Path, s.read = "/api/v1/repos/search?limit=1", ConfirmGogs
	case ProductBitbucketDC:
		s.Path, s.read = "/rest/api/1.0/application-properties", ConfirmBitbucketDC
	case ProductJenkins:
		s.Path, s.read, s.Accept = "/login", ConfirmJenkins, "text/html"
	case ProductSonarQube:
		s.Path, s.read = root.SonarPrefix+"/api/system/status", ConfirmSonarQube
	case ProductNexus:
		if root.Nexus2 {
			s.Path, s.read = "/service/local/status", ConfirmNexus2
		} else {
			s.Path, s.read = "/service/rest/v1/status", ConfirmNexus3
		}
	case ProductArtifactory:
		s.Path, s.read = "/artifactory/api/system/ping", ConfirmArtifactory
	case ProductGerrit:
		s.Path, s.read = "/config/server/version", ConfirmGerrit
	}
	return s
}

// fallbackStep is the second confirm for a product whose first confirm can
// miss on a real instance: GitLab older than the manifest, and Artifactory
// served at the path root.
func fallbackStep(p Product) (Step, bool) {
	switch p {
	case ProductGitLab:
		return Step{Product: p, Accept: acceptJSON, Path: "/api/v4/version", read: ConfirmGitLabVersion}, true
	case ProductArtifactory:
		return Step{Product: p, Accept: acceptJSON, Path: "/api/system/ping", read: ConfirmArtifactory}, true
	}
	return Step{}, false
}

// stateStep is the one request that proves the anonymous state of a confirmed
// product. Nexus 2 is legacy and gets none.
func stateStep(p Product, root Root) (Step, bool) {
	s := Step{Product: p, Accept: acceptJSON, State: true}
	switch p {
	case ProductGitLab:
		s.Path, s.read = "/api/v4/projects?per_page=1&simple=true", gitlabStateConfirm
	case ProductGitea, ProductForgejo:
		s.Path, s.read = "/api/v1/repos/search?limit=1", giteaStateConfirm(p)
	case ProductBitbucketDC:
		s.Path, s.read = BitbucketStatePath, stateOnly(p, BitbucketState)
	case ProductSonarQube:
		s.Path, s.read = root.SonarPrefix+SonarStatePath, stateOnly(p, SonarState)
	case ProductNexus:
		if root.Nexus2 {
			return Step{}, false
		}
		s.Path, s.read = NexusStatePath, nexusStateConfirm
	case ProductArtifactory:
		s.Path, s.read = ArtifactoryStatePath, stateOnly(p, ArtifactoryState)
	case ProductGerrit:
		s.Path, s.read = GerritStatePath, stateOnly(p, GerritState)
	default:
		return Step{}, false
	}
	return s, true
}

func stateOnly(p Product, f func(int, http.Header, []byte) State) ConfirmFunc {
	return func(status int, h http.Header, body []byte) Confirm {
		return Confirm{Product: p, State: f(status, h, body)}
	}
}

func nexusStateConfirm(status int, h http.Header, body []byte) Confirm {
	st, ok := NexusState(status, h, body)
	return Confirm{OK: ok, Product: ProductNexus, State: st}
}

// gitlabStateConfirm reads one anonymous project page. Anonymous callers only
// ever see public projects, and no setting turns the API into a 401 by itself,
// so 200 [] is "present, nothing public".
func gitlabStateConfirm(status int, h http.Header, body []byte) Confirm {
	if st, ok := authState(status, h); ok {
		return Confirm{Product: ProductGitLab, State: st}
	}
	var arr []json.RawMessage
	if status != http.StatusOK || looksHTML(body) || json.Unmarshal(body, &arr) != nil || arr == nil {
		return Confirm{Product: ProductGitLab, State: StateUnknown}
	}
	if len(arr) == 0 {
		return Confirm{Product: ProductGitLab, State: StateEmpty}
	}
	return Confirm{Product: ProductGitLab, State: StateOpen}
}

func giteaStateConfirm(p Product) ConfirmFunc {
	return func(status int, h http.Header, body []byte) Confirm {
		if status == http.StatusForbidden && giteaMessage(body) == giteaSignIn {
			return Confirm{Product: p, State: StateLoginRequired}
		}
		c := ConfirmGogs(status, h, body) // same envelope
		if !c.OK {
			if st, ok := authState(status, h); ok {
				return Confirm{Product: p, State: st}
			}
			return Confirm{Product: p, State: StateUnknown}
		}
		return Confirm{Product: p, State: c.State}
	}
}

// NextStep is the pure probe plan of SPEC 2. Given R1 and the steps already
// sent, it returns the next request, or false when the host is identified, has
// failed every guess, or the budget of MaxProbeSteps is spent.
//
//   - R1 matched a product: confirm it (with one fallback confirm for GitLab and
//     Artifactory), then one state request. Jenkins needs no confirm: its
//     header is on every answer, and R1's status is the state.
//   - R1 matched nothing: confirm the first hinted product, and on a miss the
//     second. A hit then gets its state request if the budget allows.
//   - R1 was a WAF challenge: nothing more is sent.
func NextStep(root Root, hints []Product, done []Done) (Step, bool) {
	if len(done) >= MaxProbeSteps || root.State == StateBlocked {
		return Step{}, false
	}
	if root.Product == ProductJenkins {
		return Step{}, false
	}
	if p, ok := confirmed(done); ok {
		if last := done[len(done)-1]; last.Step.State || last.Result.State != StateUnknown {
			return Step{}, false
		}
		return stateStep(p, root)
	}
	if root.Matched && root.Product != ProductNone {
		if len(done) == 0 {
			return confirmStep(root.Product, root), true
		}
		return fallbackStep(root.Product)
	}
	tried := map[Product]bool{}
	for _, d := range done {
		tried[d.Step.Product] = true
	}
	for _, p := range hints {
		if p == ProductForgejo {
			p = ProductGitea
		}
		if !tried[p] && p != ProductNone && p != ProductDotGit {
			return confirmStep(p, root), true
		}
	}
	return Step{}, false
}

// confirmed returns the product of the first confirm that proved one.
func confirmed(done []Done) (Product, bool) {
	for _, d := range done {
		if d.Result.OK {
			return d.Result.Product, true
		}
	}
	return ProductNone, false
}

// HostCap is the hard request cap per host for a product (SPEC 12), clones
// not included.
func HostCap(p Product) int {
	switch p {
	case ProductGitLab, ProductBitbucketDC:
		return 30
	case ProductGitea, ProductForgejo, ProductGogs:
		return 50
	case ProductJenkins:
		return 80
	case ProductSonarQube:
		return 300
	case ProductNexus:
		return 150
	case ProductArtifactory:
		return 250
	case ProductGerrit:
		return 15
	case ProductDotGit:
		return 2
	}
	return 4 // three fingerprint requests plus the http:// fallback
}
