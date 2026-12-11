// Package weblink builds the web links of repos, commits, file locations and
// accounts. It is the only place that turns entity keys and finding fields
// into URLs.
//
// Every function returns the URL and whether it is exact: a location is
// exact when the link opens the file at the reported line in a format that
// was checked against the live site. A link that only reaches the repo, the
// commit, a package version or a CI run, or whose format is not verified, is
// returned with exact=false. No link is "".
//
// Keys, paths and commits come from scanned, attacker-controlled content, so
// every path segment is percent-encoded, dot segments are refused, commits
// must be full hex object ids, and only https URLs are returned. Base URLs
// taken from API data must pass safeBase.
package weblink

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/store"
)

// WikiSuffix marks a wiki's repo key (collectors.WikiSuffix: the collectors
// package imports this one, so the constant cannot be shared).
const WikiSuffix = "#wiki"

// reCommit is a full SHA-1 or SHA-256 object id.
var reCommit = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// ValidCommit reports whether c is a full lower-case hex object id. Links
// are never built from anything else.
func ValidCommit(c string) bool { return reCommit.MatchString(c) }

// Location is the web page of a finding's file at its commit, anchored at
// its line when the platform has line anchors.
func Location(repo store.Entity, f store.Finding) (string, bool) {
	switch repo.Platform {
	case "npm":
		return npmLocation(repo, f.Commit)
	case "pypi":
		return pypiLocation(repo, f)
	case "gha":
		return ghaLocation(repo, f)
	case "gist":
		return gistLocation(repo, f.Commit)
	}
	s, ok := siteOf(repo)
	if !ok {
		return "", false
	}
	if s.wiki {
		return s.wikiURL()
	}
	return s.location(f.Commit, f.File, f.Line)
}

// Commit is the web page of one commit. For a synthetic artifact repo it is
// the package version or CI run the commit stands for (exact=false).
func Commit(repo store.Entity, sha string) (string, bool) {
	switch repo.Platform {
	case "npm":
		return npmLocation(repo, sha)
	case "pypi":
		return pypiLocation(repo, store.Finding{Commit: sha})
	case "gha":
		return ghaRun(repo, sha)
	case "gist":
		return gistLocation(repo, sha)
	}
	s, ok := siteOf(repo)
	if !ok || s.wiki || !ValidCommit(sha) {
		return "", false
	}
	return s.base + s.commit + sha, s.exact
}

// Repo is the web page of a repo, package or CI history.
func Repo(repo store.Entity) (string, bool) {
	switch repo.Platform {
	case "npm":
		if n, ok := npmName(repo.Key); ok {
			return "https://www.npmjs.com/package/" + n, true
		}
		return "", false
	case "pypi":
		if n, ok := segment(repo.Key); ok {
			return "https://pypi.org/project/" + n + "/", true
		}
		return "", false
	case "gha":
		return ghaActions(repo)
	case "gist":
		if b, ok := gistBase(repo); ok {
			return b, true
		}
		return "", false
	}
	s, ok := siteOf(repo)
	if !ok {
		return "", false
	}
	if s.wiki {
		return s.wikiURL()
	}
	return s.base, s.exact
}

// accountBases are the profile URL prefixes of the public platforms.
var accountBases = map[string]string{
	"github": "https://github.com/", "gist": "https://github.com/", "gha": "https://github.com/",
	"gitlab": "https://gitlab.com/", "codeberg": "https://codeberg.org/", "bitbucket": "https://bitbucket.org/",
	"huggingface": "https://huggingface.co/", "npm": "https://www.npmjs.com/~", "pypi": "https://pypi.org/user/",
}

// Account is the profile page of a user, org or workspace. Self-hosted
// accounts need the instance: data.web_url or data.url from its API, or
// data.host (then exact=false: the scheme and any sub-path are guessed).
func Account(platform, handle string, data map[string]any) (string, bool) {
	h, ok := segment(handle)
	if !ok {
		return "", false
	}
	if b, ok := accountBases[platform]; ok {
		u := b + h
		if platform == "pypi" || platform == "bitbucket" {
			u += "/"
		}
		return u, true
	}
	if !strings.HasPrefix(platform, selfhostedPrefix) {
		return "", false
	}
	// The API URL must be on the instance's host when that is known, as for
	// repos: an instance cannot send report readers to another site.
	host, hasHost := validHost(str(data, "host"))
	for _, k := range []string{"web_url", "url"} {
		if b, ok := safeBase(str(data, k)); ok && (!hasHost || baseHost(b) == host) {
			return b, true
		}
	}
	if hasHost {
		return "https://" + host + "/" + h, false
	}
	return "", false
}

// orgBases are the organization page prefixes of the package registries. Forge
// orgs and groups share the account URL space and go through Account.
var orgBases = map[string]string{"npm": "https://www.npmjs.com/org/", "pypi": "https://pypi.org/org/"}

// Org is the page of a registry organization: an npm scope (without "@") or a
// PyPI organization.
func Org(platform, name string) (string, bool) {
	b, known := orgBases[platform]
	n, ok := segment(name)
	if !known || !ok {
		return "", false
	}
	if platform == "pypi" {
		n += "/"
	}
	return b + n, true
}

// Version is the package version or CI run an artifact commit stands for
// (data.commits[sha]), "" for a real git repo.
func Version(repo store.Entity, sha string) string {
	if str(repo.Data, "artifact") == "" {
		return ""
	}
	c := commitInfo(repo, sha)
	if v := str(c, "v"); v != "" {
		return v
	}
	if run, ok := num(c["run_id"]); ok {
		v := "run " + strconv.FormatInt(run, 10)
		if a, ok := num(c["attempt"]); ok && a > 1 {
			v += " attempt " + strconv.FormatInt(a, 10)
		}
		return v
	}
	return ""
}

// commitInfo is data.commits[sha] of a synthetic artifact repo: version
// ("v"), source file URL ("src"), stripped top directory ("prefix"), and for
// CI logs "run_id", "attempt", "jobs" (job name to job id) and "steps" (file
// to step number).
func commitInfo(repo store.Entity, sha string) map[string]any {
	cs, _ := repo.Data["commits"].(map[string]any)
	c, _ := cs[sha].(map[string]any)
	return c
}

func str(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

// num reads a positive integer stored by Go code (int, int64) or decoded
// from JSON (float64, string).
func num(v any) (int64, bool) {
	var n int64
	switch x := v.(type) {
	case int:
		n = int64(x)
	case int64:
		n = x
	case float64:
		if x != float64(int64(x)) || x > 1<<53 {
			return 0, false
		}
		n = int64(x)
	case string:
		p, err := strconv.ParseInt(x, 10, 64)
		if err != nil {
			return 0, false
		}
		n = p
	default:
		return 0, false
	}
	return n, n > 0
}

// lineAnchor is "#<prefix><n>", or "" without a line.
func lineAnchor(prefix string, line int) string {
	if line <= 0 {
		return ""
	}
	return "#" + prefix + strconv.Itoa(line)
}

// renderedExts are files that forges render instead of showing their source,
// so a line anchor does nothing unless the source view is asked for.
var renderedExts = map[string]bool{
	".md": true, ".markdown": true, ".mdown": true, ".mkdn": true, ".mkd": true, ".mdwn": true,
	".rst": true, ".adoc": true, ".asciidoc": true, ".asc": true, ".org": true, ".textile": true,
	".rdoc": true, ".mediawiki": true, ".wiki": true, ".creole": true, ".pod": true, ".ipynb": true,
	".svg": true, ".csv": true, ".tsv": true, ".geojson": true, ".topojson": true,
}

func rendered(file string) bool { return renderedExts[strings.ToLower(path.Ext(file))] }

// table reports a CSV or TSV file, rendered as a table with row numbers.
func table(file string) bool {
	ext := strings.ToLower(path.Ext(file))
	return ext == ".csv" || ext == ".tsv"
}

// GitHubHead links a file on the default branch of a GitHub repo. Code search
// returns a path with no commit id, so this is the one link without one. The
// file may have moved since: the link is never exact.
func GitHubHead(full, file string) (string, bool) {
	k, ok := segments(full)
	p, okp := escPath(file)
	if !ok || !okp || strings.Count(full, "/") != 1 {
		return "", false
	}
	return "https://github.com/" + k + "/blob/HEAD/" + p, true
}
