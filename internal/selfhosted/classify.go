package selfhosted

import (
	"bytes"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// RootCap is how much of the R1 body is read and classified (SPEC 2).
const RootCap = 256 << 10

// Root is what R1 (GET /) says about a host.
type Root struct {
	Product Product
	State   State // provisional: only set when R1 alone proves it
	Version string
	// Matched is set when a marker fired. Blocked hosts are matched with no
	// product: the answer came from the WAF, so nothing else can be read.
	Matched  bool
	Status   int
	Title    string
	Server   string
	Location string
	// Nexus2 marks the legacy Nexus 2 line, which has its own confirm endpoint.
	Nexus2 bool
	// SonarPrefix is "/sonarqube" when R1 redirected into that context path.
	SonarPrefix string
}

// ClassifyRoot is the spec's pure classifier of R1: status, headers and the
// first 256 KiB of the body.
func ClassifyRoot(status int, h http.Header, body []byte) (Product, State, bool) {
	r := ExamineRoot(status, h, body)
	return r.Product, r.State, r.Matched
}

var (
	reTitle      = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reNexus3     = regexp.MustCompile(`^Nexus/(3\.[^\s(]+)`)
	reNexus2     = regexp.MustCompile(`^Nexus/(2\.[^\s(]+)`)
	reNexusEdit  = regexp.MustCompile(`^Nexus/3\.\S+ \((\w+)\)`)
	reJFrogVer   = regexp.MustCompile(`^Artifactory/(\S+)`)
	reMetaGitea  = regexp.MustCompile(`(?i)<meta\s+name="author"\s+content="Gitea - Git with a cup of tea"`)
	reTitleGogs  = regexp.MustCompile(`(?i)<title>\s*Gogs`)
	reTitleSonar = regexp.MustCompile(`(?i)<title>\s*SonarQube`)
)

// ExamineRoot classifies R1 on the first marker that fires, in the order of
// SPEC 2. The WAF check runs first: a challenge page comes from the edge, so
// any other marker in it says nothing about the origin.
func ExamineRoot(status int, h http.Header, body []byte) Root {
	if h == nil {
		h = http.Header{}
	}
	if len(body) > RootCap {
		body = body[:RootCap]
	}
	r := Root{Status: status, Server: h.Get("Server"), Location: h.Get("Location"), Title: PageTitle(body), State: StateUnknown}
	if isWAF(status, h, body) {
		r.Matched, r.State = true, StateBlocked
		return r
	}
	for _, m := range rootMatchers {
		if m(&r, status, h, body) {
			r.Matched = true
			return r
		}
	}
	return r
}

type rootMatcher func(r *Root, status int, h http.Header, body []byte) bool

var rootMatchers = []rootMatcher{
	matchJenkins, matchNexus, matchArtifactory, matchGitLab, matchGogs,
	matchForgejo, matchGitea, matchBitbucket, matchGerrit, matchSonar,
}

func matchJenkins(r *Root, status int, h http.Header, _ []byte) bool {
	v, ok := headerPresent(h, "X-Jenkins")
	if !ok {
		return false
	}
	r.Product, r.Version = ProductJenkins, v
	switch {
	case status == http.StatusOK:
		r.State = StateOpen
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		r.State = StateLoginRequired
	}
	return true
}

func matchNexus(r *Root, _ int, h http.Header, _ []byte) bool {
	s := h.Get("Server")
	if m := reNexus3.FindStringSubmatch(s); m != nil {
		r.Product, r.Version = ProductNexus, m[1]
		return true
	}
	if m := reNexus2.FindStringSubmatch(s); m != nil {
		r.Product, r.Version, r.Nexus2 = ProductNexus, m[1], true
		return true
	}
	return false
}

func matchArtifactory(r *Root, _ int, h http.Header, _ []byte) bool {
	v, okV := headerPresent(h, "X-JFrog-Version")
	_, okID := headerPresent(h, "X-Artifactory-Id")
	if !okV && !okID {
		return false
	}
	r.Product = ProductArtifactory
	if m := reJFrogVer.FindStringSubmatch(v); m != nil {
		r.Version = m[1]
	}
	return true
}

func matchGitLab(r *Root, status int, h http.Header, _ []byte) bool {
	if isRedirect(status) && strings.HasSuffix(locationPath(h), "/users/sign_in") {
		r.Product = ProductGitLab
		return true
	}
	if hasCookie(h, "_gitlab_session") {
		r.Product = ProductGitLab
		return true
	}
	return false
}

func matchGogs(r *Root, _ int, h http.Header, body []byte) bool {
	if hasCookie(h, "i_like_gogs") || bytes.Contains(body, []byte("gogs-theme")) || reTitleGogs.Match(body) {
		r.Product = ProductGogs
		return true
	}
	return false
}

func matchForgejo(r *Root, _ int, _ http.Header, body []byte) bool {
	if bytes.Contains(body, []byte("Powered by Forgejo")) {
		r.Product = ProductForgejo
		return true
	}
	return false
}

func matchGitea(r *Root, _ int, h http.Header, body []byte) bool {
	if bytes.Contains(body, []byte("Powered by Gitea")) || reMetaGitea.Match(body) || hasCookie(h, "i_like_gitea") {
		r.Product = ProductGitea
		return true
	}
	return false
}

// matchBitbucket is UNVERIFIED (SPEC 16). R2 always confirms it.
func matchBitbucket(r *Root, status int, h http.Header, _ []byte) bool {
	if !isRedirect(status) {
		return false
	}
	if _, ok := headerPresent(h, "X-Arequestid"); !ok {
		return false
	}
	p := locationPath(h)
	if strings.HasSuffix(p, "/login") || strings.HasSuffix(p, "/dashboard") {
		r.Product = ProductBitbucketDC
		return true
	}
	return false
}

// matchGerrit is UNVERIFIED (SPEC 16). R2 always confirms it.
func matchGerrit(r *Root, _ int, _ http.Header, body []byte) bool {
	if bytes.Contains(body, []byte("Gerrit Code Review")) || bytes.Contains(body, []byte("<gr-app")) {
		r.Product = ProductGerrit
		return true
	}
	return false
}

// matchSonar is UNVERIFIED (SPEC 16). R2 always confirms it.
func matchSonar(r *Root, status int, h http.Header, body []byte) bool {
	loc := locationPath(h)
	if reTitleSonar.Match(body) || (isRedirect(status) && strings.Contains(loc, "/sessions/new")) {
		r.Product = ProductSonarQube
		if strings.HasPrefix(loc, "/sonarqube/") {
			r.SonarPrefix = "/sonarqube"
		}
		return true
	}
	return false
}

// isWAF matches a Cloudflare challenge (header or the "Just a moment..." page).
// SPEC 13 also names Akamai and Imperva block pages, but no sample of them
// exists, so a 403 HTML page without a product marker is left to the caller.
func isWAF(status int, h http.Header, body []byte) bool {
	if strings.EqualFold(strings.TrimSpace(h.Get("Cf-Mitigated")), "challenge") {
		return true
	}
	return status == http.StatusForbidden && bytes.Contains(body, []byte("<title>Just a moment...</title>"))
}

// LooksBlocked is the fallback rule of SPEC 13 for a host where nothing
// matched: a 403 HTML page with no product marker is treated as a block page.
func LooksBlocked(r Root, h http.Header) bool {
	if r.Matched || r.Status != http.StatusForbidden {
		return false
	}
	return strings.Contains(strings.ToLower(h.Get("Content-Type")), "text/html")
}

// PageTitle is the HTML title, unescaped and trimmed to 200 characters. It is
// attacker-controlled text: store it, never render it unescaped.
func PageTitle(body []byte) string {
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	t := strings.Join(strings.Fields(html.UnescapeString(string(m[1]))), " ")
	if r := []rune(t); len(r) > 200 {
		t = string(r[:200])
	}
	return t
}

func isRedirect(status int) bool { return status >= 300 && status < 400 }

func headerPresent(h http.Header, k string) (string, bool) {
	vs, ok := h[http.CanonicalHeaderKey(k)]
	if !ok || len(vs) == 0 {
		return "", false
	}
	return strings.TrimSpace(vs[0]), true
}

func locationPath(h http.Header) string {
	loc := h.Get("Location")
	if loc == "" {
		return ""
	}
	u, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	return strings.TrimRight(u.Path, "/")
}

func hasCookie(h http.Header, name string) bool {
	for _, v := range h.Values("Set-Cookie") {
		if strings.HasPrefix(strings.TrimSpace(v), name+"=") {
			return true
		}
	}
	return false
}
