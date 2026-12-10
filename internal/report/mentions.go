package report

import (
	"path"
	"regexp"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
)

// Repos found by code search only because they mention a company domain are
// mostly noise: news feeds, detection rules, vendored copies of the same file,
// re-uploads, and link lists. MentionNoise sorts them so the report lists the
// few leads (config files, repos of people tied to the company) and counts the
// rest. It is report-only: nothing is collected or scanned differently.

var (
	reMentionConfig = collectors.MentionConfigPath
	reMentionDetect = regexp.MustCompile(`(?i)sigma|(^|/)(detections?|hunting|atomics?|yara|attack-pattern|enterprise-attack|escu)(/|$)|attack-pattern--|\.rules$|(^|/)rules?/.*\.(ya?ml|toml|json|kql|spl|yar|md|xml)$|_rules?/.*\.(ya?ml|toml|json)$|(^|/)T\d{4}(\.\d{3})?(/|\.|-)|hayabusa|chainsaw|(^|/)maps/[^/]+\.map$|security_content/|detection-rules/`)
	reMentionFeed   = regexp.MustCompile(`(?i)(^|/)(archive|daily|weekly|output/cache|feeds?|rss|secnews|news|digest|newsletters?|ezines?|link_trove|twitter)(/|$)|\.opml$|feeds?\.(txt|ya?ml|json|toml|csv)$`)
	reFeedDate      = regexp.MustCompile(`\d{4}[-_.]\d{2}[-_.]\d{2}|(^|/)\d{4}/\d{2}/\d{2}(/|\.)|(^|/)\d{4}/\d{2}/[^/]+\.(tsv|md|json)$`)
	reMentionData   = regexp.MustCompile(`(?i)\.(sql|csv|log|bak|dump|db|sqlite|ya?ml|env|conf|cfg|ini|gz|zip|tar|xlsx?)$`)
	reFeedName      = regexp.MustCompile(`(?i)rss|feed|news|daily|picker|yarb|newsletter|digest|weekly|trends|secdaily|kindle|aggregat|hacker-?news|secnews`)
	reListName      = regexp.MustCompile(`(?i)awesome|cheat-?sheet|hacktricks|oscp|writeups?|bookmarks?|(^|[-_.])(resources?|links|reading|learning|roadmap|curated|collections?|lists?|notes|notebook|bible|tips|wiki|knowledge|kb|study|books?|gitbook|course|guide|references?|ctfs?|interview)([-_.]|$)`)
	reDocPath       = regexp.MustCompile(`(?i)(^|/)readme[^/]*$|\.(md|markdown|mdx|rst|html?|txt|org|adoc|opml|ipynb)$`)
	reBlogPath      = regexp.MustCompile(`(?i)(^|/)(_posts|_drafts|content/posts?|posts?|blog)/`)
	reMentionDate   = regexp.MustCompile(`\d{4}[-_.]\d{2}[-_.]\d{2}`)
	genericBasename = map[string]bool{"setup.py": true, "package.json": true, "requirements.txt": true, "makefile": true, "dockerfile": true, "utils.py": true, "__init__.py": true}
	reTwoSegKey     = regexp.MustCompile(`(?i)^(readme.*|index\..*|constants\.py|main\..*|app\..*)$`)
)

// Mention noise classes.
const (
	MentionLead    = "lead"
	MentionFeed    = "news or link feed"
	MentionDetect  = "detection rules or ATT&CK data"
	MentionVendor  = "the same file vendored in many repos"
	MentionCopy    = "re-upload of a repo seen under other owners"
	MentionList    = "link list or study notes"
	MentionBlog    = "blog post citing the company"
	MentionPlain   = "" // residual: listed
	mentionNameMin = 3
)

// mentionRepo is one code-search repo: owner/name and the matched paths.
type mentionRepo struct {
	Key   string
	Paths []string
}

// MentionNoise classifies mention repos. tied reports owners already tied to
// the company: their repos are leads.
func MentionNoise(repos []mentionRepo, tied func(owner string) bool) map[string]string {
	fileRepos := map[string]map[string]bool{} // file key -> repos
	nameOwners := map[string]map[string]bool{}
	pathRepos := map[string]map[string]bool{} // name|path -> repos
	for _, r := range repos {
		owner, name, _ := strings.Cut(r.Key, "/")
		if nameOwners[name] == nil {
			nameOwners[name] = map[string]bool{}
		}
		nameOwners[name][owner] = true
		for _, p := range r.Paths {
			k := mentionFileKey(p)
			if fileRepos[k] == nil {
				fileRepos[k] = map[string]bool{}
			}
			fileRepos[k][r.Key] = true
			pk := name + "|" + strings.ToLower(p)
			if pathRepos[pk] == nil {
				pathRepos[pk] = map[string]bool{}
			}
			pathRepos[pk][r.Key] = true
		}
	}
	out := map[string]string{}
	for _, r := range repos {
		owner, name, _ := strings.Cut(r.Key, "/")
		n := len(r.Paths)
		count := func(re *regexp.Regexp, not *regexp.Regexp) int {
			c := 0
			for _, p := range r.Paths {
				if re.MatchString(p) && (not == nil || !not.MatchString(p)) {
					c++
				}
			}
			return c
		}
		switch {
		case tied(owner):
			out[r.Key] = MentionLead
		case count(reMentionConfig, reMentionDetect) > 0:
			out[r.Key] = MentionLead
		case n > 0 && feedLike(r, name, count(reMentionFeed, reMentionData)):
			out[r.Key] = MentionFeed
		case n > 0 && 2*count(reMentionDetect, nil) >= n:
			out[r.Key] = MentionDetect
		case n > 0 && vendoredEverywhere(r, fileRepos):
			out[r.Key] = MentionVendor
		case len(nameOwners[name]) >= mentionNameMin && sharesPaths(r, name, pathRepos) >= 2:
			out[r.Key] = MentionCopy
		case n > 0 && reListName.MatchString(name) && 2*count(reDocPath, nil) >= n:
			out[r.Key] = MentionList
		case n > 0 && 2*blogPaths(r, name) >= n:
			out[r.Key] = MentionBlog
		default:
			out[r.Key] = MentionPlain
		}
	}
	return out
}

// mentionFileKey is the lowercased basename, or the last two segments for
// names too generic to identify a file (README, index, main, ...).
func mentionFileKey(p string) string {
	p = strings.ToLower(p)
	base := path.Base(p)
	if reTwoSegKey.MatchString(base) {
		return path.Base(path.Dir(p)) + "/" + base
	}
	return base
}

// vendoredEverywhere: every matched file is one that 5 or more mention repos
// hold, and none is generic or a top-level README.
func vendoredEverywhere(r mentionRepo, fileRepos map[string]map[string]bool) bool {
	for _, p := range r.Paths {
		base := strings.ToLower(path.Base(p))
		if genericBasename[base] || (!strings.Contains(p, "/") && strings.HasPrefix(base, "readme")) {
			return false
		}
		if len(fileRepos[mentionFileKey(p)]) < 5 {
			return false
		}
	}
	return true
}

// sharesPaths counts other same-name repos holding an identical matched path.
func sharesPaths(r mentionRepo, name string, pathRepos map[string]map[string]bool) int {
	others := map[string]bool{}
	for _, p := range r.Paths {
		for k := range pathRepos[name+"|"+strings.ToLower(p)] {
			if k != r.Key {
				others[k] = true
			}
		}
	}
	return len(others)
}

// feedLike: most matched paths are feed/news paths, or the repo is named like a
// feed and holds any. Dated paths count only for feed-named repos (otherwise
// they are blog posts, or backups and logs).
func feedLike(r mentionRepo, name string, feed int) bool {
	if reFeedName.MatchString(name) {
		for _, p := range r.Paths {
			if reFeedDate.MatchString(p) && !reMentionFeed.MatchString(p) && !reMentionData.MatchString(p) {
				feed++
			}
		}
		return feed > 0
	}
	return 2*feed >= len(r.Paths)
}

func blogPaths(r mentionRepo, name string) int {
	c := 0
	for _, p := range r.Paths {
		if reBlogPath.MatchString(p) || (reMentionDate.MatchString(p) && strings.HasSuffix(strings.ToLower(name), ".github.io")) {
			c++
		}
	}
	return c
}
