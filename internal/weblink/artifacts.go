package weblink

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Links of gists and of synthetic artifact repos (npm, PyPI, Actions logs).
// An artifact commit is a package version or a CI run, not something a forge
// shows, so none of these links is exact.

// gistBase is the gist's html_url from the GitHub API (data.url).
func gistBase(repo store.Entity) (string, bool) {
	b, ok := safeBase(str(repo.Data, "url"))
	if !ok || baseHost(b) != "gist.github.com" {
		return "", false
	}
	return b, true
}

// gistLocation is the gist at a revision. GitHub's per-file line anchor
// (#file-<slug>-L<n>) is not verified, so the link stops at the revision.
func gistLocation(repo store.Entity, sha string) (string, bool) {
	b, ok := gistBase(repo)
	if !ok || !ValidCommit(sha) {
		return "", false
	}
	return b + "/" + sha, false
}

// npmLocation is the code tab of the package version a commit stands for.
// npm has no per-file or per-line URL: file and line stay in their columns.
func npmLocation(repo store.Entity, sha string) (string, bool) {
	name, ok := npmName(repo.Key)
	if !ok {
		return "", false
	}
	u := "https://www.npmjs.com/package/" + name
	if v, ok := segment(str(commitInfo(repo, sha), "v")); ok {
		u += "/v/" + v + "?activeTab=code"
	}
	return u, false
}

// npmName escapes "name" or "@scope/name".
func npmName(key string) (string, bool) {
	if n := strings.Count(key, "/"); n > 1 || n == 1 && !strings.HasPrefix(key, "@") {
		return "", false
	}
	return segments(key)
}

// pypiVersion is the release page of the version a commit stands for, or the
// project page when the version is unknown.
func pypiVersion(repo store.Entity, sha string) (string, bool) {
	name, ok := segment(repo.Key)
	if !ok {
		return "", false
	}
	u := "https://pypi.org/project/" + name + "/"
	if v, ok := segment(str(commitInfo(repo, sha), "v")); ok {
		u += v + "/"
	}
	return u, true
}

// pypiLocation deep-links into the distribution file through PyPI's
// inspector. Its #line.N anchor is not verified (REVIEW.md C14).
func pypiLocation(repo store.Entity, f store.Finding) (string, bool) {
	if u, ok := pypiInspector(repo, f); ok {
		return u, false
	}
	u, _ := pypiVersion(repo, f.Commit)
	return u, false
}

// pypiInspector needs the file URL (data.commits[sha].src, under
// files.pythonhosted.org/packages/) and the top directory stripped from an
// sdist (prefix), so that the in-archive path is prefix/path.
func pypiInspector(repo store.Entity, f store.Finding) (string, bool) {
	c := commitInfo(repo, f.Commit)
	name, ok1 := segment(repo.Key)
	v, ok2 := segment(str(c, "v"))
	src, ok3 := safeBase(str(c, "src"))
	if !ok1 || !ok2 || !ok3 || baseHost(src) != "files.pythonhosted.org" {
		return "", false
	}
	u, err := url.Parse(src)
	if err != nil {
		return "", false
	}
	dist, ok := escPath(strings.TrimPrefix(u.Path, "/packages/"))
	if !ok || !strings.HasPrefix(u.Path, "/packages/") {
		return "", false
	}
	inner := f.File
	if p := str(c, "prefix"); p != "" {
		inner = p + "/" + f.File
	}
	in, ok := escPath(inner)
	if !ok {
		return "", false
	}
	return "https://inspector.pypi.io/project/" + name + "/" + v + "/packages/" + dist + "/" + in + lineAnchor("line.", f.Line), true
}

// ghaActions is the Actions page of the repo key "owner/repo".
func ghaActions(repo store.Entity) (string, bool) {
	if strings.Count(repo.Key, "/") != 1 {
		return "", false
	}
	n, ok := segments(repo.Key)
	if !ok {
		return "", false
	}
	return "https://github.com/" + n + "/actions", true
}

// ghaRun is the CI run (and attempt) a log commit stands for, or the
// Actions page when the run is unknown.
func ghaRun(repo store.Entity, sha string) (string, bool) {
	base, ok := ghaActions(repo)
	if !ok {
		return "", false
	}
	c := commitInfo(repo, sha)
	run, ok := num(c["run_id"])
	if !ok {
		return base, false
	}
	u := base + "/runs/" + strconv.FormatInt(run, 10)
	if a, ok := num(c["attempt"]); ok {
		u += "/attempts/" + strconv.FormatInt(a, 10)
	}
	return u, false
}

// ghaLocation is the job page of a log file "<workflow>/<job>.txt" when the
// job id is known (data.commits[sha].jobs), with a "#step:S:L" anchor when
// the step is known (data.commits[sha].steps by file). The anchor is not
// verified (REVIEW.md C14), and logs expire, so the link is never exact.
func ghaLocation(repo store.Entity, f store.Finding) (string, bool) {
	base, ok := ghaActions(repo)
	if !ok {
		return "", false
	}
	c := commitInfo(repo, f.Commit)
	run, okRun := num(c["run_id"])
	jobs, _ := c["jobs"].(map[string]any)
	segs := strings.Split(f.File, "/")
	if !okRun || len(segs) < 2 || jobs == nil {
		return ghaRun(repo, f.Commit)
	}
	job, ok := num(jobs[strings.TrimSuffix(segs[1], ".txt")])
	if !ok {
		return ghaRun(repo, f.Commit)
	}
	u := base + "/runs/" + strconv.FormatInt(run, 10) + "/job/" + strconv.FormatInt(job, 10)
	steps, _ := c["steps"].(map[string]any)
	if step, ok := num(steps[f.File]); ok && f.Line > 0 {
		u += "#step:" + strconv.FormatInt(step, 10) + ":" + strconv.Itoa(f.Line)
	}
	return u, false
}
