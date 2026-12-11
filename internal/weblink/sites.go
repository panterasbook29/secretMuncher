package weblink

import (
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/store"
)

// selfhostedPrefix starts the platform of a self-hosted service
// ("selfhosted:gitlab"). The key is "<host>[:port]/<path>".
const selfhostedPrefix = "selfhosted:"

// site is the URL layout of one git forge repo. The formats are the ones
// verified live in forges/SPEC.md (sections 1.11, 2.8, 3.8 and 4.10).
type site struct {
	base   string // https://host/owner/repo, no trailing slash
	blob   string // between base and "<sha>/<path>"
	commit string // between base and "<sha>"
	render string // query that shows a rendered file's source with line ids, "" when none is known
	line   string // line anchor prefix ("L" gives #L12)
	wikiAt string // the wiki page after base, "" when the forge has none
	wiki   bool   // the repo is a wiki: there is only the wiki page link
	exact  bool   // the file, line and commit formats were checked on the live site
	// rowAnchors: the rendered CSV and TSV table keeps the #L<n> row links
	// (GitHub documents linking to a row of a rendered CSV file).
	rowAnchors bool
}

// layouts of the forge families. base, wiki and exact are set per repo.
var (
	layoutGitHub    = site{blob: "/blob/", commit: "/commit/", line: "L", wikiAt: "/wiki", rowAnchors: true}
	layoutGitLab    = site{blob: "/-/blob/", commit: "/-/commit/", render: "plain=1", line: "L", wikiAt: "/-/wikis/home"}
	layoutGitea     = site{blob: "/src/commit/", commit: "/commit/", render: "display=source", line: "L", wikiAt: "/wiki"}
	layoutGogs      = site{blob: "/src/", commit: "/commit/", line: "L", wikiAt: "/wiki"}
	layoutBitbucket = site{blob: "/src/", commit: "/commits/", line: "lines-", wikiAt: "/wiki"}
	layoutHF        = site{blob: "/blob/", commit: "/commit/", render: "code=true", line: "L"}
)

// selfhostedLayouts are the self-hosted products that get file links. Gogs'
// formats were not checked live, so its links are never exact.
var selfhostedLayouts = map[string]struct {
	layout site
	exact  bool
}{
	"gitlab": {layoutGitLab, true}, "gitea": {layoutGitea, true}, "forgejo": {layoutGitea, true}, "gogs": {layoutGogs, false},
}

// siteOf resolves a git repo entity to its layout and base URL.
func siteOf(repo store.Entity) (site, bool) {
	key, wiki := strings.CutSuffix(repo.Key, WikiSuffix)
	var s site
	var ok bool
	switch repo.Platform {
	case "github":
		// The label keeps the owner's case. A wiki link is built from the
		// key, as it always was.
		name := repo.Label
		if wiki || name == "" {
			name = key
		}
		s, ok = publicSite(layoutGitHub, "https://github.com/", name, 2)
	case "gitlab":
		s, ok = publicSite(layoutGitLab, "https://gitlab.com/", cased(repo.Label, key, wiki), 0)
	case "codeberg":
		s, ok = publicSite(layoutGitea, "https://codeberg.org/", cased(repo.Label, key, wiki), 2)
	case "bitbucket":
		s, ok = publicSite(layoutBitbucket, "https://bitbucket.org/", cased(repo.Label, key, wiki), 2)
	case "huggingface":
		s, ok = hfSite(key, repo.Label)
	default:
		s, ok = selfhostedSite(repo, key, wiki)
	}
	s.wiki = wiki
	return s, ok
}

// cased returns the label when it is the key in the forge's own spelling. Keys
// are lower case, links read better (and on case-sensitive paths only work) in
// the original case. A label that is a display name, or a wiki whose label is
// the parent's, falls back to the key.
func cased(label, key string, wiki bool) string {
	if !wiki && label != "" && strings.EqualFold(label, key) {
		return label
	}
	return key
}

// publicSite is a repo on a public forge: base + escaped key. nseg is the
// exact number of segments the key must have, 0 for two or more (GitLab
// subgroups).
func publicSite(l site, host, key string, nseg int) (site, bool) {
	n := strings.Count(key, "/") + 1
	if (nseg > 0 && n != nseg) || n < 2 {
		return site{}, false
	}
	p, ok := segments(key)
	if !ok {
		return site{}, false
	}
	l.base, l.exact = host+p, true
	return l, true
}

// hfPrefixes map Hugging Face key prefixes to URL prefixes: models have none.
var hfPrefixes = map[string]string{"models": "", "datasets": "datasets/", "spaces": "spaces/"}

// hfSite is a Hugging Face model, dataset or space. The key is
// "<type>/<id>"; an id is "<ns>/<name>" or a legacy top-level name.
func hfSite(key, label string) (site, bool) {
	kind, id, _ := strings.Cut(key, "/")
	// The label is the id, with or without its type prefix, in original case.
	if _, l, ok := strings.Cut(label, "/"); ok && strings.EqualFold(label, key) {
		id = l
	} else {
		id = cased(label, id, false)
	}
	prefix, known := hfPrefixes[kind]
	if !known || id == "" || strings.Count(id, "/") > 1 {
		return site{}, false
	}
	p, ok := segments(id)
	if !ok {
		return site{}, false
	}
	l := layoutHF
	l.base, l.exact = "https://huggingface.co/"+prefix+p, true
	return l, true
}

// selfhostedSite is a repo on a self-hosted GitLab, Gitea, Forgejo or Gogs.
// The base comes from the API (data.web_url for GitLab, data.url for the
// Gitea family) when it is on the key's host: that keeps a sub-path install
// and the scheme right. Otherwise it is guessed from the key, and the links
// are not exact.
func selfhostedSite(repo store.Entity, key string, wiki bool) (site, bool) {
	product, isSH := strings.CutPrefix(repo.Platform, selfhostedPrefix)
	sl, known := selfhostedLayouts[product]
	if !isSH || !known {
		return site{}, false
	}
	hostPart, rest, _ := strings.Cut(key, "/")
	host, ok := validHost(hostPart)
	if !ok || !strings.Contains(rest, "/") {
		return site{}, false
	}
	p, ok := segments(rest)
	if !ok {
		return site{}, false
	}
	l := sl.layout
	l.base = "https://" + host + "/" + p
	if wiki {
		return l, true
	}
	for _, k := range []string{"web_url", "url"} {
		if b, ok := safeBase(str(repo.Data, k)); ok && baseHost(b) == host {
			l.base, l.exact = b, sl.exact
			break
		}
	}
	return l, true
}

// location is the file at a commit, with the line anchor. A file path that
// cannot be linked falls back to the commit page.
func (s site) location(sha, file string, line int) (string, bool) {
	if !ValidCommit(sha) {
		return "", false
	}
	p, ok := escPath(file)
	if !ok {
		return s.base + s.commit + sha, false
	}
	u := s.base + s.blob + sha + "/" + p
	exact := s.exact && line > 0
	if line > 0 && rendered(file) {
		// GitHub has a source view (?plain=1) too, but adding it would change
		// the links of existing runs, so its layout has no render query and
		// the anchor is only marked as not exact.
		switch {
		case s.render != "":
			u += "?" + s.render
		case !(s.rowAnchors && table(file)):
			exact = false
		}
	}
	return u + lineAnchor(s.line, line), exact
}

// wikiURL is the wiki's page. Wikis have no stable file-at-commit view.
func (s site) wikiURL() (string, bool) {
	if s.wikiAt == "" {
		return "", false
	}
	return s.base + s.wikiAt, false
}
