package registry

import (
	"net/url"
	"regexp"
	"strings"
)

// RepoRef is a repository link from package metadata.
type RepoRef struct {
	// Platform and Key follow CONVENTIONS.md (github "owner/repo", gitlab the
	// full path, gist the id). Case is kept as written. The caller applies the
	// platform's case rule. Both are empty when the host is not a known forge.
	Platform string
	Key      string
	// Host is the lower-case host name, set whenever one could be parsed, so a
	// link to an unknown host can still become a self-hosted lead.
	Host string
}

var (
	scpLike   = regexp.MustCompile(`^[A-Za-z0-9._-]+@([A-Za-z0-9.-]+):(.+)$`)
	shorthand = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)
	segment   = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	gistID    = regexp.MustCompile(`^[0-9a-fA-F]{6,64}$`)
)

// forgeHosts maps a public forge host to its platform string.
var forgeHosts = map[string]string{
	"github.com":      "github",
	"gist.github.com": "gist",
	"gitlab.com":      "gitlab",
	"codeberg.org":    "codeberg",
	"bitbucket.org":   "bitbucket",
}

// githubReserved are first path segments of github.com that are not owners.
var githubReserved = map[string]bool{
	"sponsors": true, "orgs": true, "users": true, "topics": true, "marketplace": true,
	"apps": true, "settings": true, "features": true, "about": true, "login": true,
	"collections": true, "explore": true, "trending": true, "search": true, "site": true,
	"enterprise": true, "pricing": true, "readme": true, "customer-stories": true,
}

// gitlabRoutes end a GitLab project path in old-style URLs without "/-/".
var gitlabRoutes = map[string]bool{
	"tree": true, "blob": true, "raw": true, "issues": true, "merge_requests": true,
	"commits": true, "commit": true, "wikis": true, "pipelines": true, "releases": true, "tags": true,
}

// ParseRepo reads the repository forms npm and PyPI metadata use:
// "github:o/r", "gitlab:g/s/p", "bitbucket:w/r", "gist:id", bare "o/r" (GitHub
// by npm's rule), scp-like "git@host:o/r.git", and URLs with git+, ssh, git or
// http(s) schemes, including deep links such as /tree/main/pkg. Userinfo is
// dropped. ok is false when no known forge repository was found.
func ParseRepo(raw string) (ref RepoRef, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, " \t\r\n\x00") {
		return RepoRef{}, false
	}
	if p, rest, found := strings.Cut(raw, ":"); found && !strings.HasPrefix(rest, "//") {
		switch strings.ToLower(p) {
		case "github", "gitlab", "bitbucket", "gist":
			return fromPath(shortHost(strings.ToLower(p)), rest)
		}
	}
	if shorthand.MatchString(raw) {
		return fromPath("github.com", raw)
	}
	if m := scpLike.FindStringSubmatch(raw); m != nil && !strings.Contains(raw, "://") {
		return fromPath(strings.ToLower(m[1]), m[2])
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(strings.TrimPrefix(raw, "git+"))
	if err != nil || u.Hostname() == "" {
		return RepoRef{}, false
	}
	return fromPath(strings.ToLower(u.Hostname()), u.Path)
}

func shortHost(p string) string {
	switch p {
	case "github":
		return "github.com"
	case "gitlab":
		return "gitlab.com"
	case "bitbucket":
		return "bitbucket.org"
	}
	return "gist.github.com"
}

func fromPath(host, path string) (RepoRef, bool) {
	host = strings.TrimSuffix(strings.TrimPrefix(host, "www."), ".")
	ref := RepoRef{Host: host}
	platform := forgeHosts[host]
	path, _, _ = strings.Cut(path, "#")
	path, _, _ = strings.Cut(path, "?")
	var parts []string
	for _, s := range strings.Split(path, "/") {
		if s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) > 0 {
		parts[len(parts)-1] = strings.TrimSuffix(parts[len(parts)-1], ".git")
	}
	var key string
	switch platform {
	case "gist":
		key = gistKey(parts)
	case "gitlab":
		key = gitlabKey(parts)
	case "github":
		if len(parts) >= 2 && !githubReserved[strings.ToLower(parts[0])] {
			key = ownerRepo(parts)
		}
	case "codeberg", "bitbucket":
		key = ownerRepo(parts)
	}
	if key == "" {
		return ref, false
	}
	ref.Platform, ref.Key = platform, key
	return ref, true
}

func ownerRepo(parts []string) string {
	if len(parts) < 2 || !safeSegment(parts[0]) || !safeSegment(parts[1]) {
		return ""
	}
	return parts[0] + "/" + parts[1]
}

// gistKey takes the last id-looking segment: /<user>/<id> and /<id> both occur.
func gistKey(parts []string) string {
	for i := len(parts) - 1; i >= 0 && i >= len(parts)-2; i-- {
		if gistID.MatchString(parts[i]) {
			return strings.ToLower(parts[i])
		}
	}
	return ""
}

// gitlabKey keeps the full group path. GitLab nests at most 20 levels, and a
// project path ends at "/-/" or, in old links, at a route name.
func gitlabKey(parts []string) string {
	var keep []string
	for i, s := range parts {
		if s == "-" || (i >= 2 && gitlabRoutes[s]) {
			break
		}
		if !safeSegment(s) || len(keep) == 21 {
			return ""
		}
		keep = append(keep, s)
	}
	if len(keep) < 2 {
		return ""
	}
	keep[len(keep)-1] = strings.TrimSuffix(keep[len(keep)-1], ".git")
	return strings.Join(keep, "/")
}

func safeSegment(s string) bool {
	return segment.MatchString(s) && s != "." && s != ".."
}
