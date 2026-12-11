package collectors

import (
	"context"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Homepage crawls a few well-known pages of each seed domain and extracts links to
// the company's social and code-platform accounts, plus on-domain email addresses.
// A link published by the company itself is the strongest attribution there is.
type Homepage struct{}

func (Homepage) Name() string { return "homepage" }

func (Homepage) Accepts(_ *engine.Env, e store.Entity) bool { return e.Kind == KDomain && isSeed(e) }

var homepagePaths = []string{"/", "/about", "/about-us", "/company", "/careers", "/contact", "/team", "/security.txt", "/.well-known/security.txt"}

var (
	reHref  = regexp.MustCompile(`(?i)(?:href|content|src)\s*=\s*["']([^"'\s]+)["']`)
	reURL   = regexp.MustCompile(`https?://[^\s"'<>\\)]+`)
	reEmail = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
)

func (Homepage) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	// Reading the public site is the one visit to the company's own hosts that
	// needs no --active. Every other request to them is refused by the guard.
	ctx = fetch.AllowHost(ctx)
	fetched := 0
	schemes := []string{"https://", "https://www.", "http://"}
	for i, p := range homepagePaths {
		var body []byte
		var pageURL string
		answered := false // some scheme got an HTTP response
		for _, scheme := range schemes {
			u := scheme + e.Key + p
			r, err := env.HTTP.Get(ctx, u, map[string]string{"Accept": "text/html,*/*"})
			if err == nil {
				answered = true
			}
			if err == nil && r.Status == 200 {
				body, pageURL = r.Body, r.URL
				if i == 0 {
					schemes = []string{scheme} // the rest of the site lives here
				}
				break
			}
		}
		if i == 0 && !answered {
			out.Gap("domain:"+e.Key, "homepage unreachable over https and http; other paths skipped")
			return nil
		}
		if body == nil {
			continue
		}
		fetched++
		if err := extractLinks(env, out, pageURL, string(body)); err != nil {
			return err
		}
	}
	if fetched == 0 {
		out.Gap("domain:"+e.Key, "no homepage page could be fetched over https or http")
	}
	return nil
}

// Link is a classified platform link.
type Link struct {
	Kind     string // social, org or account
	Platform string
	Handle   string
}

var reservedGitHub = map[string]bool{
	"about": true, "features": true, "login": true, "join": true, "pricing": true, "sponsors": true,
	"marketplace": true, "topics": true, "explore": true, "security": true, "site": true, "contact": true,
	"enterprise": true, "team": true, "customer-stories": true, "readme": true, "apps": true, "settings": true,
	"collections": true, "trending": true, "events": true, "github": false, "notifications": true, "new": true,
	"search": true, "pulls": true, "issues": true, "codespaces": true, "solutions": true, "resources": true,
	"stars": true, "partners": true, "orgs": false, "customers": true, "mobile": true, "copilot": true, "education": true,
	"premium-support": true, "home": true, "dashboard": true, "trust-center": true, "why-github": true,
}

var reservedSocial = map[string]bool{
	"share": true, "sharer": true, "sharer.php": true, "intent": true, "home": true, "hashtag": true,
	"search": true, "i": true, "plugins": true, "tr": true, "dialog": true, "watch": true, "embed": true,
	"login": true, "signup": true, "privacy": true, "legal": true, "about": true, "help": true, "explore": true,
	"p": true, "reel": true, "stories": true, "feed": true, "shareArticle": true, "results": true, "playlist": true,
}

// ClassifyLink maps a URL to a platform account, if it is one we track.
func ClassifyLink(raw string) (Link, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return Link{}, false
	}
	host := strings.TrimPrefix(strings.ToLower(u.Host), "www.")
	host = strings.TrimPrefix(host, "m.")
	parts := strings.FieldsFunc(u.Path, func(r rune) bool { return r == '/' })
	first := func() string {
		if len(parts) == 0 {
			return ""
		}
		return parts[0]
	}
	ok := func(h string) bool { return h != "" && !reservedSocial[h] && !strings.ContainsAny(h, "?=&") }
	switch {
	case host == "linkedin.com" && len(parts) >= 2 && (parts[0] == "company" || parts[0] == "school" || parts[0] == "showcase"):
		return Link{"social", "linkedin", strings.ToLower(parts[1])}, true
	case host == "twitter.com" || host == "x.com":
		h := strings.TrimPrefix(first(), "@")
		if ok(h) {
			return Link{"social", "x", strings.ToLower(h)}, true
		}
	case host == "facebook.com" || host == "fb.com":
		if h := first(); ok(h) && h != "profile.php" && h != "pages" && h != "groups" {
			return Link{"social", "facebook", strings.ToLower(h)}, true
		}
	case host == "instagram.com":
		if h := first(); ok(h) {
			return Link{"social", "instagram", strings.ToLower(h)}, true
		}
	case host == "youtube.com":
		h := first()
		if strings.HasPrefix(h, "@") {
			return Link{"social", "youtube", strings.ToLower(h)}, true
		}
		if (h == "c" || h == "channel" || h == "user") && len(parts) >= 2 {
			return Link{"social", "youtube", h + "/" + parts[1]}, true
		}
	case host == "bsky.app" && len(parts) >= 2 && parts[0] == "profile":
		return Link{"social", "bluesky", strings.ToLower(parts[1])}, true
	case host == "medium.com":
		if h := first(); ok(h) {
			return Link{"social", "medium", strings.ToLower(strings.TrimPrefix(h, "@"))}, true
		}
	case strings.HasSuffix(host, ".medium.com"):
		return Link{"social", "medium", strings.TrimSuffix(host, ".medium.com")}, true
	case host == "github.com":
		h := first()
		if h == "orgs" && len(parts) >= 2 {
			h = parts[1]
		}
		if h != "" && !reservedGitHub[strings.ToLower(h)] {
			return Link{"org", "github", orgKey(h)}, true
		}
	case strings.HasSuffix(host, ".github.io"):
		return Link{"org", "github", orgKey(strings.TrimSuffix(host, ".github.io"))}, true
	case host == "gitlab.com":
		// GitLab's own group URLs are gitlab.com/groups/<path>.
		h := first()
		if strings.EqualFold(h, "groups") && len(parts) >= 2 {
			h = parts[1]
		}
		if forgeHandle(h, reservedGitLab) {
			return Link{"org", "gitlab", orgKey(h)}, true
		}
	case host == "huggingface.co":
		if h := first(); forgeHandle(h, reservedHF) {
			return Link{"org", "huggingface", orgKey(h)}, true
		}
	case host == "codeberg.org":
		if h := first(); forgeHandle(h, reservedCodeberg) {
			return Link{"org", "codeberg", orgKey(h)}, true
		}
	case host == "bitbucket.org":
		if h := first(); forgeHandle(h, reservedBitbucket) {
			return Link{"org", "bitbucket", orgKey(h)}, true
		}
	case host == "hub.docker.com" && len(parts) >= 2 && (parts[0] == "u" || parts[0] == "r" || parts[0] == "orgs"):
		return Link{"org", "dockerhub", orgKey(parts[1])}, true
	case host == "npmjs.com" && len(parts) >= 2 && parts[0] == "org":
		if h := parts[1]; forgeHandle(h, nil) {
			return Link{"org", "npm", orgKey(h)}, true
		}
	case host == "npmjs.com" && len(parts) >= 1 && strings.HasPrefix(parts[0], "~"):
		// npmjs.com/~<user> is a user page, not a scope (REVIEW C2).
		if h := strings.TrimPrefix(parts[0], "~"); forgeHandle(h, nil) {
			return Link{"account", "npm", orgKey(h)}, true
		}
	case host == "pypi.org" && len(parts) >= 2 && parts[0] == "user":
		if h := parts[1]; forgeHandle(h, nil) {
			return Link{"account", "pypi", orgKey(h)}, true
		}
	case host == "pypi.org" && len(parts) >= 2 && parts[0] == "org":
		if h := parts[1]; forgeHandle(h, nil) {
			return Link{"org", "pypi", orgKey(h)}, true
		}
	}
	return Link{}, false
}

// Reserved first path segments of the forges: site pages, not owners. The
// lists come from experience (forges SPEC 7) and are not a complete route list.
var (
	reservedGitLab = map[string]bool{"groups": true, "users": true, "explore": true, "-": true, "help": true,
		"dashboard": true, "projects": true, "search": true, "api": true, "snippets": true}
	reservedHF = map[string]bool{"models": true, "datasets": true, "spaces": true, "docs": true, "blog": true,
		"organizations": true, "collections": true, "papers": true, "settings": true, "join": true, "login": true,
		"pricing": true, "posts": true, "learn": true, "tasks": true, "enterprise": true, "api": true}
	reservedCodeberg  = map[string]bool{"explore": true, "user": true, "api": true, "assets": true, "-": true}
	reservedBitbucket = map[string]bool{"account": true, "dashboard": true, "product": true, "blog": true,
		"site": true, "repo": true, "workspace": true}
)

// forgeHandle accepts a first path segment as an owner handle. No forge
// allows white space or control characters in one, and a segment of only
// spaces would become an empty key.
func forgeHandle(h string, reserved map[string]bool) bool {
	if h == "" || h == "." || h == ".." || reserved[strings.ToLower(h)] || strings.ContainsAny(h, "?=&") {
		return false
	}
	return strings.IndexFunc(h, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

func extractLinks(env *engine.Env, out *engine.Out, pageURL, body string) error {
	body = html.UnescapeString(body)
	candidates := map[string]bool{}
	for _, m := range reHref.FindAllStringSubmatch(body, -1) {
		candidates[m[1]] = true
	}
	for _, m := range reURL.FindAllString(body, -1) {
		candidates[strings.TrimRight(m, ".,;")] = true
	}
	for c := range candidates {
		l, ok := ClassifyLink(c)
		if !ok {
			continue
		}
		kind := KSocial
		switch l.Kind {
		case "org":
			kind = KOrg
		case "account":
			kind = KAccount
		}
		id, err := out.Entity(kind, l.Platform, l.Handle, l.Handle, nil)
		if err != nil {
			return err
		}
		if err := out.Evidence(id, "linked_from_company_site", pageURL, PtsLinkedFromSite, pageURL); err != nil {
			return err
		}
		if err := out.Edge(out.Parent().ID, id, "links_to"); err != nil {
			return err
		}
	}
	for _, m := range reEmail.FindAllString(body, -1) {
		addr := strings.ToLower(m)
		if !env.Run.Config.IsSeedDomain(names.Host(addr)) || strings.HasSuffix(addr, ".png") {
			continue
		}
		id, err := out.Entity(KEmail, "", addr, addr, map[string]any{"role_address": isRoleAddress(addr)})
		if err != nil {
			return err
		}
		if err := out.Evidence(id, "found_on_company_site", pageURL, PtsLinkedFromSite, pageURL); err != nil {
			return fmt.Errorf("email evidence: %w", err)
		}
	}
	return nil
}

func isRoleAddress(addr string) bool { return people.IsRoleAddress(addr) }
