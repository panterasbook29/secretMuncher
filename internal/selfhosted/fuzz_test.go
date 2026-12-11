package selfhosted

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every parser of server bytes in this package has a fuzz target. The
// properties checked are the safety ones: no panic, no URL that leaves the
// probed origin, no userinfo kept, no unsafe repo path.

func addTestdataSeeds(f *testing.F, names ...string) {
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join("testdata", n))
		if err == nil {
			f.Add(b)
		}
	}
}

func FuzzClassifyRoot(f *testing.F) {
	for _, n := range []string{"jenkins_root403.html", "root_try.gogs.io.html", "gitea_login.head.html",
		"gitlab_cloudflare_challenge_403.html", "root_codeberg.org.head.html"} {
		b, err := os.ReadFile(filepath.Join("testdata", n))
		if err == nil {
			f.Add(403, "X-Jenkins", "2.1", b)
			f.Add(200, "Set-Cookie", "i_like_gogs=1", b)
		}
	}
	f.Add(302, "Location", "/users/sign_in", []byte(nil))
	f.Add(200, "Server", "Nexus/3.70.1-02 (OSS)", []byte(nil))
	f.Add(200, "X-JFrog-Version", "Artifactory/7.1 1", []byte("OK"))
	f.Add(403, "Cf-Mitigated", "challenge", []byte("<title>Just a moment...</title>"))
	f.Fuzz(func(t *testing.T, status int, key, value string, body []byte) {
		h := http.Header{}
		h.Add(key, value)
		r := ExamineRoot(status, h, body)
		p, st, ok := ClassifyRoot(status, h, body)
		if p != r.Product || st != r.State || ok != r.Matched {
			t.Fatal("ClassifyRoot disagrees with ExamineRoot")
		}
		if st == StateBlocked && p != ProductNone {
			t.Fatal("a WAF answer named a product")
		}
		if !ok && p != ProductNone {
			t.Fatal("a product without a matched marker")
		}
		if len([]rune(r.Title)) > 200 {
			t.Fatal("title not trimmed")
		}
		_ = LooksBlocked(r, h)
	})
}

func FuzzGerrit(f *testing.F) {
	addTestdataSeeds(f, "gerrit_version.txt", "gerrit_projects.txt")
	f.Add([]byte(")]}'\n{}"))
	f.Add([]byte(")]}'\r\n\"3.9\""))
	f.Add([]byte("\xef\xbb\xbf)]}'\n{\"a\":{\"_more_projects\":true}}"))
	f.Fuzz(func(t *testing.T, body []byte) {
		rest, ok := StripXSSI(body)
		if ok && !bytes.HasPrefix(bytes.TrimPrefix(body, utf8BOM), gerritXSSI) {
			t.Fatal("stripped a body without the prefix")
		}
		if !ok && rest != nil {
			t.Fatal("rest returned without the prefix")
		}
		if v, ok := ParseGerritVersion(body); ok && !reVersionish.MatchString(v) {
			t.Fatalf("version %q accepted", v)
		}
		ps, _, err := ParseGerritProjects(body)
		if err == nil {
			for i := 1; i < len(ps); i++ {
				if ps[i-1].Name > ps[i].Name {
					t.Fatal("projects not sorted")
				}
			}
		}
		_ = GerritState(200, nil, body)
		_ = ConfirmGerrit(200, nil, body)
	})
}

var reFuzzHead = regexp.MustCompile(`^(?:ref: refs/\S+|[0-9a-f]{40}|[0-9a-f]{64})$`)

func FuzzDotGitHead(f *testing.F) {
	addTestdataSeeds(f, "dotgit_HEAD.SYNTHETIC.txt")
	f.Add([]byte("<html>ref: refs/heads/main</html>"))
	f.Add([]byte(strings.Repeat("ab", 20)))
	f.Add([]byte("ref: refs/heads/.invalid\r\n"))
	f.Fuzz(func(t *testing.T, body []byte) {
		if !MatchDotGitHead(200, body) {
			return
		}
		if len(body) > dotGitHeadMax || looksHTML(body) {
			t.Fatal("matched an oversized or HTML body")
		}
		if !reFuzzHead.Match(bytes.TrimSpace(body)) {
			t.Fatalf("matched %q", body)
		}
		if MatchDotGitHead(404, body) {
			t.Fatal("matched a 404")
		}
	})
}

func FuzzDotGitConfig(f *testing.F) {
	addTestdataSeeds(f, "dotgit_config.SYNTHETIC.txt")
	f.Add([]byte("[core]\n[remote \"o\"]\n url = https://u:p@h.invalid/x.git\n"))
	f.Add([]byte("[core]\n[remote.o]\nurl=\"ssh://git:pw@h.invalid/x\" ; c\n"))
	f.Fuzz(func(t *testing.T, body []byte) {
		rs, ok := ParseDotGitConfig(200, body)
		if !ok && rs != nil {
			t.Fatal("remotes returned for a rejected config")
		}
		for _, r := range rs {
			checkStripped(t, r.URL)
		}
	})
}

// checkStripped asserts the safety property of a stripped URL: an http(s) URL
// keeps no userinfo, and no URL keeps a password.
func checkStripped(t *testing.T, s StrippedURL) {
	t.Helper()
	if s.URL == "" || scpLike(s.URL) {
		return
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatalf("kept a URL that does not parse: %q", s.URL)
	}
	if u.User == nil {
		return
	}
	if _, hasPW := u.User.Password(); hasPW {
		t.Fatalf("password kept in %q", s.URL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ssh" && scheme != "git+ssh" {
		t.Fatalf("userinfo kept in %q", s.URL)
	}
}

func FuzzStripUserinfo(f *testing.F) {
	for _, s := range []string{"https://tok@h.invalid/x", "https://u:p@h.invalid/x", "git@h.invalid:x.git",
		"ssh://git:pw@h.invalid/x", "https://u:p%zz@h.invalid/x", "http://a@b@c/", "HTTPS://U:P@H/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		checkStripped(t, StripUserinfo(raw))
	})
}

var fuzzOrigin = &url.URL{Scheme: "https", Host: "git.example.invalid"}

// checkItem asserts that a listed item stays on the probed origin and has a
// path that is safe to turn into a mirror path.
func checkItem(t *testing.T, it Item) {
	t.Helper()
	if !safeRepoPath(it.Path) && it.Kind == "repo" {
		t.Fatalf("unsafe path %q", it.Path)
	}
	for _, raw := range []string{it.CloneURL, it.WebURL} {
		u, err := url.Parse(raw)
		if err != nil || !SameOrigin(fuzzOrigin, u) || u.User != nil {
			t.Fatalf("URL %q leaves the origin", raw)
		}
	}
	if !strings.HasPrefix(it.Key, "git.example.invalid/") {
		t.Fatalf("key %q", it.Key)
	}
}

func FuzzGitLabProjects(f *testing.F) {
	addTestdataSeeds(f, "gl_projects_simple.SYNTHETIC.json")
	f.Add([]byte(`[{"id":1,"path_with_namespace":"a/b","http_url_to_repo":"file:///etc","web_url":"//evil.invalid/x"}]`))
	f.Add([]byte(`[{"id":1,"path_with_namespace":"a/b","http_url_to_repo":"https://u:p@x.invalid/../../c"}]`))
	f.Fuzz(func(t *testing.T, body []byte) {
		items, _, err := ParseGitLabProjects(fuzzOrigin, body)
		if err != nil {
			return
		}
		for _, it := range items {
			checkItem(t, it)
		}
	})
}

func FuzzGiteaRepos(f *testing.F) {
	addTestdataSeeds(f, "gitea_repos_search.SYNTHETIC.json", "gogs_repos_search.SYNTHETIC.json")
	f.Add([]byte(`{"ok":true,"data":[{"id":1,"full_name":"a/b","clone_url":"https://x.invalid:99/a/b.git","original_url":"https://t@up.invalid/x"}]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		items, _, err := ParseGiteaRepos(fuzzOrigin, body)
		if err != nil {
			return
		}
		for _, it := range items {
			checkItem(t, it)
			if s, ok := it.Data["original_url"].(string); ok {
				checkStripped(t, StrippedURL{URL: s})
			}
		}
	})
}

func FuzzJenkinsJobs(f *testing.F) {
	addTestdataSeeds(f, "jenkins_api_jobs.SYNTHETIC.json", "jenkins_ci_proxy_stub_api.json")
	f.Add([]byte(`{"_class":"x","jobs":[{"name":"a","url":"https://h/job/a/","lastBuild":{"timestamp":"12","actions":[{"remoteUrls":["https://u:p@h/x"]}]}}]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		jobs, err := ParseJenkinsJobs(hdr("X-Jenkins", "2"), body, "")
		if err != nil {
			return
		}
		for _, j := range jobs {
			if p, ok := jenkinsJobPath(j.Path); !ok || p != j.Path {
				t.Fatalf("job path %q is not a job path", j.Path)
			}
			for _, r := range j.RemoteURLs {
				checkStripped(t, r)
			}
		}
		l := finishJenkins(Listing{}, fuzzOrigin, jobs)
		for _, it := range l.Items {
			u, err := url.Parse(it.WebURL)
			if err != nil || !SameOrigin(fuzzOrigin, u) {
				t.Fatalf("web URL %q", it.WebURL)
			}
		}
	})
}

func FuzzFollowLink(f *testing.F) {
	f.Add(`<https://git.example.invalid/api/v4/projects?id_after=5>; rel="next"`)
	f.Add(`<//evil.invalid/x>; rel="next", </p2>; rel="last"`)
	f.Add(`<https://u:p@git.example.invalid/x>; rel=next`)
	page := &url.URL{Scheme: "https", Host: "git.example.invalid", Path: "/api/v4/projects"}
	f.Fuzz(func(t *testing.T, link string) {
		h := http.Header{"Link": {link}}
		target := linkRel(h, "next")
		next, err := FollowLink(fuzzOrigin, page, target)
		if err != nil {
			return
		}
		if !SameOrigin(fuzzOrigin, next) || next.User != nil {
			t.Fatalf("followed %q", next)
		}
		if lu := LogURL(next); strings.Contains(lu, "?") || strings.Contains(lu, "@") && next.User != nil {
			t.Fatalf("log form %q", lu)
		}
	})
}
