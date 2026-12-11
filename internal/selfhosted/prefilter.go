package selfhosted

import (
	"net"
	"strings"

	"golang.org/x/net/publicsuffix"
)

var (
	gitHints      = []Product{ProductGitLab, ProductGitea, ProductBitbucketDC, ProductGerrit}
	artifactHints = []Product{ProductNexus, ProductArtifactory}
	giteaHints    = []Product{ProductGitea, ProductGogs}
	ciHints       = []Product{ProductJenkins, ProductGitLab} // GitLab often lives on ci.
	// genericHints is every product, tried in this order within the budget.
	genericHints = []Product{
		ProductGitLab, ProductGitea, ProductJenkins, ProductBitbucketDC, ProductSonarQube,
		ProductNexus, ProductArtifactory, ProductGerrit, ProductGogs,
	}
)

// tokenHints is the keyword table of SPEC 1. `repo` and `repos` sit in both the
// forge row and the artifact row, so they get both lists.
var tokenHints = map[string][]Product{
	"gitlab": {ProductGitLab}, "gl": {ProductGitLab},
	// Gitea answers the Gogs confirm (repo search) too, so the Gitea version
	// endpoint, which Gogs lacks, is always tried first.
	"gitea": giteaHints, "forgejo": giteaHints, "gogs": giteaHints,
	"git": gitHints, "code": gitHints, "scm": gitHints, "src": gitHints,
	"source": gitHints, "vcs": gitHints,
	"repo":      append(append([]Product{}, gitHints...), artifactHints...),
	"repos":     append(append([]Product{}, gitHints...), artifactHints...),
	"bitbucket": {ProductBitbucketDC}, "stash": {ProductBitbucketDC}, "bb": {ProductBitbucketDC},
	"gerrit": {ProductGerrit}, "review": {ProductGerrit},
	"jenkins": ciHints, "ci": ciHints, "cd": ciHints, "build": ciHints, "builds": ciHints, "hudson": ciHints,
	"sonar": {ProductSonarQube}, "sonarqube": {ProductSonarQube}, "quality": {ProductSonarQube}, "sq": {ProductSonarQube},
	"nexus": artifactHints, "maven": artifactHints, "mvn": artifactHints, "npm": artifactHints,
	"pypi": artifactHints, "registry": artifactHints, "packages": artifactHints, "pkg": artifactHints,
	"artifacts": artifactHints, "repository": artifactHints,
	"artifactory": {ProductArtifactory}, "jfrog": {ProductArtifactory}, "af": {ProductArtifactory},
}

// genericTokens send a host through every product within the budget.
var genericTokens = map[string]bool{"devops": true, "tools": true, "dev": true}

// HostHint is the pre-filter verdict for one host.
type HostHint struct {
	Products []Product // ordered guess list, empty when the host is not worth a probe
	Generic  bool      // a devops/tools/dev token matched
	Tokens   []string
	Apex     string // registrable domain
}

// Probe reports whether the host passed the pre-filter.
func (h HostHint) Probe() bool { return len(h.Products) > 0 }

// HostTokens splits the labels left of the registrable domain on `.` and `-`,
// lower-cases them and strips trailing digits (gitlab01 -> gitlab).
func HostTokens(host string) (tokens []string, apex string) {
	host = normHost(host)
	apex, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || host == apex {
		return nil, apex
	}
	left := strings.TrimSuffix(host, "."+apex)
	for _, t := range strings.FieldsFunc(left, func(r rune) bool { return r == '.' || r == '-' }) {
		t = strings.TrimRight(t, "0123456789")
		if t != "" {
			tokens = append(tokens, t)
		}
	}
	return tokens, apex
}

// Hints applies the pre-filter. Matching is on whole tokens only: substring
// matching would hit city, decode, circle and similar names.
func Hints(host string) HostHint {
	tokens, apex := HostTokens(host)
	h := HostHint{Tokens: tokens, Apex: apex}
	seen := map[Product]bool{}
	add := func(ps []Product) {
		for _, p := range ps {
			if !seen[p] {
				seen[p] = true
				h.Products = append(h.Products, p)
			}
		}
	}
	for _, t := range tokens {
		add(tokenHints[t])
		if genericTokens[t] {
			h.Generic = true
		}
	}
	if h.Generic {
		add(genericHints)
	}
	return h
}

// DotGitCandidate reports whether the `.git/HEAD` check runs on a host by
// default: every pre-filter hit, the apex and www. Homepage-linked hosts and
// the dotgit_all RoE switch are the caller's to add.
func DotGitCandidate(host string) bool {
	h := Hints(host)
	if h.Probe() {
		return true
	}
	n := normHost(host)
	return h.Apex != "" && (n == h.Apex || n == "www."+h.Apex)
}

func normHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(host, ".")
}
