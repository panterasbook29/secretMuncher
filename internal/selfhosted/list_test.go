package selfhosted

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
)

// listClient is a loopback client for one httptest server reached as svcHost.
func listClient(t *testing.T, h http.Handler, opt Options) (*Client, *counting, string) {
	t.Helper()
	srv, cnt := loopServer(t, h)
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	c, _ := newLoopClient(t, p, opt)
	return c, cnt, svcURL(t, srv).String()
}

func jsonReply(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func TestListGitLabKeysetPages(t *testing.T) {
	page2 := []byte(`[{"id":900,"name":"Last","path":"last","path_with_namespace":"grp/last",` +
		`"http_url_to_repo":"https://elsewhere.example.invalid/grp/last.git","visibility":"public",` +
		`"last_activity_at":"2026-01-02T03:04:05.000Z","default_branch":"main"},` +
		`{"id":901,"name":"evil","path_with_namespace":"../../etc/passwd"}]`)
	c, cnt, base := listClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id_after") == "" {
			if r.URL.Query().Get("pagination") != "keyset" || r.URL.Query().Get("per_page") != "100" {
				t.Errorf("first page query = %q", r.URL.RawQuery)
			}
			w.Header().Set("Link", fmt.Sprintf(`<http://%s/api/v4/projects?id_after=526&pagination=keyset>; rel="next"`, r.Host))
			w.Header().Set("X-Total", "4")
			jsonReply(w, 200, readTestdata(t, "gl_projects_simple.SYNTHETIC.json"))
			return
		}
		jsonReply(w, 200, page2)
	}), Options{})
	origin := mustParse(base)
	l, err := ListGitLab(context.Background(), c, origin, 0)
	if err != nil || l.Incomplete {
		t.Fatalf("err=%v listing=%+v", err, l)
	}
	if l.Pages != 2 || cnt.n.Load() != 2 || len(l.Items) != 3 || l.Skipped != 1 || l.State != StateOpen || l.Total != 4 {
		t.Fatalf("pages=%d sent=%d items=%d skipped=%d state=%q total=%d", l.Pages, cnt.n.Load(), len(l.Items), l.Skipped, l.State, l.Total)
	}
	first := l.Items[0]
	host := strings.TrimPrefix(base, "http://")
	if first.Key != host+"/platform/tools/widgets" || first.CloneURL != base+"/platform/tools/widgets.git" || first.Data["scope"] != "company" {
		t.Errorf("first item = %+v", first)
	}
	if l.Items[1].Data["empty"] != true {
		t.Error("null default_branch should mark the repo empty")
	}
	if last := l.Items[2]; last.CloneURL != base+"/grp/last.git" || last.LastActivity.IsZero() {
		t.Errorf("clone URL must move to the probed origin: %+v", last)
	}
}

func TestListGitLabStates(t *testing.T) {
	big := bytes.Repeat([]byte(" "), 9<<20)
	other, otherCnt := loopServer(t, http.HandlerFunc(ok200))
	cases := []struct {
		name       string
		h          http.HandlerFunc
		state      State
		incomplete bool
		err        error
		sent       int64
	}{
		{"empty list", func(w http.ResponseWriter, _ *http.Request) { jsonReply(w, 200, []byte(`[]`)) }, StateEmpty, false, nil, 1},
		{"sso redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://idp.example.invalid/login", http.StatusFound)
		}, StateLoginRequired, false, nil, 1},
		{"401", func(w http.ResponseWriter, _ *http.Request) { jsonReply(w, 401, []byte(`{}`)) }, StateLoginRequired, false, nil, 1},
		{"429", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "60")
			jsonReply(w, 429, nil)
		}, "", true, ErrRateLimited, 1},
		{"9 MiB page", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("["))
			_, _ = w.Write(big)
		}, "", true, ErrTruncated, 1},
		{"not json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, "", true, nil, 1},
		{"cross-host next link", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Link", `<`+other.URL+`/api/v4/projects?id_after=1>; rel="next"`)
			jsonReply(w, 200, readTestdata(t, "gl_projects_simple.SYNTHETIC.json"))
		}, StateOpen, true, nil, 1},
		{"rate limit nearly spent", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("RateLimit-Remaining", "5")
			w.Header().Set("Link", fmt.Sprintf(`<http://%s/api/v4/projects?id_after=1>; rel="next"`, r.Host))
			jsonReply(w, 200, readTestdata(t, "gl_projects_simple.SYNTHETIC.json"))
		}, StateOpen, true, nil, 1},
		{"same page again", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Link", fmt.Sprintf(`<http://%s/api/v4/projects?id_after=1>; rel="next"`, r.Host))
			jsonReply(w, 200, readTestdata(t, "gl_projects_simple.SYNTHETIC.json"))
		}, StateOpen, true, nil, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, cnt, base := listClient(t, tc.h, Options{})
			l, err := ListGitLab(context.Background(), c, mustParse(base), 0)
			if tc.err != nil && !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if tc.err == nil && tc.name != "not json" && err != nil {
				t.Fatalf("err = %v", err)
			}
			if l.State != tc.state || l.Incomplete != tc.incomplete || cnt.n.Load() != tc.sent {
				t.Fatalf("state=%q incomplete=%v (%s) sent=%d", l.State, l.Incomplete, l.Reason, cnt.n.Load())
			}
			if l.Incomplete && l.Reason == "" {
				t.Fatal("an incomplete listing needs a reason")
			}
		})
	}
	if otherCnt.n.Load() != 0 {
		t.Fatal("a cross-host next link was followed")
	}
}

func TestListGitLabOffsetFallbackAndCap(t *testing.T) {
	c, cnt, base := listClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("pagination") == "keyset" {
			jsonReply(w, 405, []byte(`{"message":"405 Method Not Allowed"}`))
			return
		}
		page := q.Get("page")
		w.Header().Set("X-Next-Page", map[string]string{"1": "2", "2": ""}[page])
		jsonReply(w, 200, []byte(fmt.Sprintf(`[{"id":%s,"path_with_namespace":"g/p%s"}]`, page, page)))
	}), Options{})
	l, err := ListGitLab(context.Background(), c, mustParse(base), 0)
	if err != nil || l.Incomplete || len(l.Items) != 2 || cnt.n.Load() != 3 {
		t.Fatalf("err=%v listing=%+v sent=%d", err, l, cnt.n.Load())
	}
	c2, cnt2, base2 := listClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", fmt.Sprintf(`<http://%s/api/v4/projects?id_after=%d>; rel="next"`, r.Host, cnt2n(r)))
		jsonReply(w, 200, []byte(fmt.Sprintf(`[{"id":%d,"path_with_namespace":"g/p"}]`, cnt2n(r))))
	}), Options{})
	l, err = ListGitLab(context.Background(), c2, mustParse(base2), 3)
	if err != nil || !l.Incomplete || !strings.Contains(l.Reason, "capped") || cnt2.n.Load() != 3 {
		t.Fatalf("cap: err=%v listing=%+v sent=%d", err, l, cnt2.n.Load())
	}
}

// cnt2n gives each page a distinct id from its id_after value.
func cnt2n(r *http.Request) int {
	var n int
	_, _ = fmt.Sscan(r.URL.Query().Get("id_after"), &n)
	return n + 1
}

func TestListGitea(t *testing.T) {
	var queries []string
	c, cnt, base := listClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		if r.URL.Query().Get("q") != "" {
			t.Error("q= must never be sent")
		}
		switch r.URL.Query().Get("page") {
		case "1":
			w.Header().Set("Link", `</api/v1/repos/search?page=2>; rel="next"`)
			w.Header().Set("X-Total-Count", "2")
			jsonReply(w, 200, readTestdata(t, "gitea_repos_search.SYNTHETIC.json"))
		default:
			jsonReply(w, 200, []byte(`{"ok":true,"data":[]}`))
		}
	}), Options{})
	l, err := ListGitea(context.Background(), c, mustParse(base), ProductGitea, 0)
	if err != nil || l.Incomplete || l.State != StateOpen || l.Pages != 2 || cnt.n.Load() != 2 {
		t.Fatalf("err=%v listing=%+v", err, l)
	}
	if len(l.Items) == 0 || l.Items[0].Data["scope"] != "company" || !strings.HasPrefix(l.Items[0].CloneURL, base+"/") {
		t.Fatalf("items = %+v", l.Items)
	}
	if !strings.Contains(queries[0], "sort=id") || !strings.Contains(queries[0], "limit=50") {
		t.Errorf("first query = %q", queries[0])
	}
}

func TestListGiteaStatesAndFallbacks(t *testing.T) {
	signin := readTestdata(t, "gitea_403_signin_required.SOURCE.json")
	c, cnt, base := listClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		jsonReply(w, 403, signin)
	}), Options{})
	l, err := ListGitea(context.Background(), c, mustParse(base), ProductForgejo, 0)
	if err != nil || l.State != StateLoginRequired || cnt.n.Load() != 1 {
		t.Fatalf("sign-in: err=%v listing=%+v", err, l)
	}

	c, cnt, base = listClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("sort") != "" {
			jsonReply(w, 422, []byte(`{"message":"bad sort"}`))
			return
		}
		jsonReply(w, 200, readTestdata(t, "gogs_repos_search.SYNTHETIC.json"))
	}), Options{})
	l, err = ListGitea(context.Background(), c, mustParse(base), ProductGitea, 0)
	if err != nil || l.Incomplete || len(l.Items) != 1 || cnt.n.Load() != 2 {
		t.Fatalf("422 fallback: err=%v listing=%+v sent=%d", err, l, cnt.n.Load())
	}

	private := []byte(`{"ok":true,"data":[{"id":1,"full_name":"a/secret","private":true},{"id":2,"full_name":"a/inside","internal":true},` +
		`{"id":3,"full_name":"a/mirror","original_url":"https://user:hunter2-token@up.example.invalid/x.git"}]}`)
	c, _, base = listClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("sort") != "" {
			t.Error("gogs gets no sort parameter")
		}
		jsonReply(w, 200, private)
	}), Options{})
	l, err = ListGitea(context.Background(), c, mustParse(base), ProductGogs, 0)
	if err != nil || len(l.Items) != 1 || l.Skipped != 2 {
		t.Fatalf("private filter: err=%v listing=%+v", err, l)
	}
	d := l.Items[0].Data
	if d["original_url"] != "https://up.example.invalid/x.git" || strings.Contains(fmt.Sprint(d), "hunter2") {
		t.Fatalf("mirror source kept its credential: %v", d)
	}
}

func TestListJenkins(t *testing.T) {
	var paths []string
	c, cnt, base := listClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if !strings.Contains(r.URL.Query().Get("tree"), "jobs[") {
			t.Errorf("no tree parameter: %q", r.URL.RawQuery)
		}
		w.Header().Set("X-Jenkins", "2.480")
		switch r.URL.Path {
		case "/api/json":
			// deploy-web, a walked folder, a folder not nested in this answer,
			// and a hostile url pointing at /script.
			jsonReply(w, 200, []byte(`{"_class":"hudson.model.Hudson","jobs":[
 {"_class":"hudson.model.FreeStyleProject","name":"deploy-web","url":"https://ci.elsewhere.invalid/job/deploy-web/","color":"blue",
  "lastBuild":{"number":42,"timestamp":1765360000000,"result":"SUCCESS",
   "actions":[{},{"remoteUrls":["https://bot:tok3n-value-123@git.example.invalid/team/web.git","git@git.example.invalid:team/web.git"]}]}},
 {"_class":"com.cloudbees.hudson.plugins.folder.Folder","name":"team-b","url":"https://ci.elsewhere.invalid/job/team-b/"},
 {"_class":"hudson.model.FreeStyleProject","name":"evil","url":"https://ci.elsewhere.invalid/script"}]}`))
		case "/job/team-b/api/json":
			jsonReply(w, 200, []byte(`{"_class":"com.cloudbees.hudson.plugins.folder.Folder","jobs":[
 {"_class":"org.jenkinsci.plugins.workflow.job.WorkflowJob","name":"svc","url":"https://ci.elsewhere.invalid/job/team-b/job/svc/","lastBuild":null}]}`))
		default:
			jsonReply(w, 404, nil)
		}
	}), Options{})
	l, jobs, err := ListJenkins(context.Background(), c, mustParse(base))
	if err != nil || l.Incomplete || l.State != StateOpen {
		t.Fatalf("err=%v listing=%+v", err, l)
	}
	if cnt.n.Load() != 2 || paths[1] != "/job/team-b/api/json" {
		t.Fatalf("requests = %v", paths)
	}
	if len(jobs) != 3 || len(l.Items) != 2 {
		t.Fatalf("jobs=%d items=%d", len(jobs), len(l.Items))
	}
	web := l.Items[0]
	if web.Kind != "ci_job" || web.WebURL != base+"/job/deploy-web/" || web.LastActivity.IsZero() {
		t.Fatalf("deploy-web = %+v", web)
	}
	if fmt.Sprint(web.Data["remote_urls"]) != "[https://git.example.invalid/team/web.git git@git.example.invalid:team/web.git]" {
		t.Errorf("remotes = %v", web.Data["remote_urls"])
	}
	if strings.Contains(fmt.Sprint(web.Data), "tok3n-value-123") || web.Data["remote_url_secrets"] == nil {
		t.Errorf("credential in a remote URL must be masked: %v", web.Data)
	}
	if l.Items[1].Name != "team-b/svc" {
		t.Errorf("folder job = %+v", l.Items[1])
	}
}

func TestListJenkinsProxyStubAndFixture(t *testing.T) {
	stubStatus, stubHdr := readHdr(t, "jenkins_ci_proxy_stub_api.hdr")
	c, _, base := listClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range stubHdr {
			if k != "Content-Length" {
				w.Header()[k] = v
			}
		}
		w.WriteHeader(stubStatus)
		_, _ = w.Write(readTestdata(t, "jenkins_ci_proxy_stub_api.json"))
	}), Options{})
	l, _, err := ListJenkins(context.Background(), c, mustParse(base))
	if !errors.Is(err, ErrProxyStub) || !l.Incomplete || len(l.Items) != 0 {
		t.Fatalf("proxy stub: err=%v listing=%+v", err, l)
	}

	jobs, err := ParseJenkinsJobs(hdr("X-Jenkins", "2"), readTestdata(t, "jenkins_api_jobs.SYNTHETIC.json"), "")
	if err != nil || len(jobs) != 3 || !jobs[1].Folder || !jobs[1].Walked || jobs[2].Name != "team-a/api" || jobs[2].Path != "/job/team-a/job/api/" {
		t.Fatalf("fixture jobs = %+v err=%v", jobs, err)
	}
	if jobs[0].LastBuild == nil || jobs[0].LastBuild.Number != 42 || jobs[0].LastBuild.Timestamp.Year() != 2025 {
		t.Errorf("last build = %+v", jobs[0].LastBuild)
	}
}

func TestJenkinsJobPath(t *testing.T) {
	good := map[string]string{
		"https://x.invalid/job/a/":              "/job/a/",
		"https://x.invalid/jenkins/job/a/job/b": "/jenkins/job/a/job/b/",
		"/job/a%20b/":                           "/job/a%20b/",
		"/job/a%3Fx%23y/":                       "/job/a%3Fx%23y/",
	}
	for in, want := range good {
		if got, ok := jenkinsJobPath(in); !ok || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"https://x.invalid/script", "https://x.invalid/job/a/script", "https://x.invalid/job/../manage/job/x",
		"https://x.invalid/job/a/build", "file:///job/a/", "/job/a%2F..%2Fscript/", "/job/%2E%2E/", "/job/a%zz/", "https://x.invalid/", "https://x.invalid/job/", "https://x.invalid/job/a/configure"} {
		if got, ok := jenkinsJobPath(bad); ok {
			t.Errorf("%s accepted as %q", bad, got)
		}
	}
}

func TestJenkinsConsoleCap(t *testing.T) {
	log := bytes.Repeat([]byte("line of build output\n"), (3<<20)/21)
	c, cnt, base := listClient(t, serve(map[string]http.HandlerFunc{
		"/job/a/lastBuild/consoleText": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Jenkins", "2")
			_, _ = w.Write(log)
		},
	}), Options{})
	origin := mustParse(base)
	body, truncated, ok, err := JenkinsConsole(context.Background(), c, origin, JenkinsJob{Path: "/job/a/"})
	if err != nil || !ok || !truncated || len(body) != JenkinsConsoleCap {
		t.Fatalf("len=%d truncated=%v ok=%v err=%v", len(body), truncated, ok, err)
	}
	_, _, ok, err = JenkinsConsole(context.Background(), c, origin, JenkinsJob{Path: "/job/none/"})
	if ok || err != nil {
		t.Fatalf("missing build: ok=%v err=%v", ok, err)
	}
	if _, _, _, err := JenkinsConsole(context.Background(), c, origin, JenkinsJob{Path: "/script/"}); err == nil {
		t.Fatal("a non-job path was requested")
	}
	if cnt.n.Load() != 2 {
		t.Fatalf("server saw %d requests, want 2", cnt.n.Load())
	}
}

func TestDetectDotGit(t *testing.T) {
	cfg := strings.Replace(string(readTestdata(t, "dotgit_config.SYNTHETIC.txt")),
		"https://git.example.invalid/", "https://deploy:ghp-synthetic-value-0001@git.example.invalid/", 1)
	head := readTestdata(t, "dotgit_HEAD.SYNTHETIC.txt")
	cases := []struct {
		name    string
		routes  map[string]http.HandlerFunc
		exposed bool
		state   State
		sent    int64
	}{
		{"soft-404 html", map[string]http.HandlerFunc{"/": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("<!doctype html><title>Not found</title>"))
		}}, false, StateUnknown, 1},
		{"404", map[string]http.HandlerFunc{}, false, StateUnknown, 1},
		{"protected", map[string]http.HandlerFunc{"/.git/": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(403)
		}}, false, StateBlocked, 1},
		{"exposed", map[string]http.HandlerFunc{
			"/.git/HEAD":   func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(head) },
			"/.git/config": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(cfg)) },
		}, true, StateOpen, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logPath := t.TempDir() + "/requests.jsonl"
			c, cnt, base := listClient(t, serve(tc.routes), Options{LogPath: logPath})
			d, err := DetectDotGit(context.Background(), c, mustParse(base))
			if err != nil || d.Exposed != tc.exposed || d.State != tc.state || cnt.n.Load() != tc.sent {
				t.Fatalf("err=%v got=%+v sent=%d", err, d, cnt.n.Load())
			}
			if !tc.exposed {
				return
			}
			if !d.ConfigRead || len(d.Remotes) != 1 || len(d.Evidence) != 2 {
				t.Fatalf("got %+v", d)
			}
			r := d.Remotes[0]
			if r.Name != "origin" || r.URL.URL != "https://git.example.invalid/team/site.git" || !r.URL.HadSecret || !strings.HasPrefix(r.URL.Masked, "depl") {
				t.Fatalf("remote = %+v", r)
			}
			logged, _ := os.ReadFile(logPath)
			if strings.Contains(fmt.Sprintf("%+v", d)+string(logged), "ghp-synthetic") {
				t.Fatal("the credential leaked into the result or the request log")
			}
		})
	}
}

func TestParseDotGitConfig(t *testing.T) {
	cfg := []byte("[core]\n\tbare = false\n[remote \"up\"]\n\turl = \"ssh://git:pw@h.invalid/x.git\" ; comment\n\tpushurl = git@h.invalid:x.git\n" +
		"[remote.old]\n\turl = https://h.invalid/old.git # note\n[branch \"main\"]\n\turl = https://not-a-remote.invalid/\n")
	rs, ok := ParseDotGitConfig(200, cfg)
	if !ok || len(rs) != 3 {
		t.Fatalf("remotes = %+v ok=%v", rs, ok)
	}
	if rs[0].URL.URL != "ssh://git@h.invalid/x.git" || !rs[0].URL.HadSecret {
		t.Errorf("ssh password kept: %+v", rs[0])
	}
	if rs[1].Key != "pushurl" || rs[1].URL.HadSecret || rs[2].Name != "old" || rs[2].URL.URL != "https://h.invalid/old.git" {
		t.Errorf("remotes = %+v", rs)
	}
	for _, bad := range [][]byte{[]byte("<html>[core]</html>"), []byte("[remote \"o\"]\nurl = https://x.invalid/\n")} {
		if _, ok := ParseDotGitConfig(200, bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, ok := ParseDotGitConfig(404, cfg); ok {
		t.Error("a 404 config was read")
	}
}

func TestMatchDotGitHead(t *testing.T) {
	sha1 := strings.Repeat("a1", 20)
	for _, b := range []string{"ref: refs/heads/main\n", "ref: refs/heads/.invalid", sha1, strings.Repeat("0f", 32) + "\n"} {
		if !MatchDotGitHead(200, []byte(b)) {
			t.Errorf("%q not matched", b)
		}
	}
	for _, b := range []string{"<html>ref: refs/heads/main</html>", "ref: refs/heads/main extra", "ref: heads/main", sha1[:39], strings.ToUpper(sha1), "", "ref: refs/heads/a\nref: refs/heads/b"} {
		if MatchDotGitHead(200, []byte(b)) {
			t.Errorf("%q matched", b)
		}
	}
	if MatchDotGitHead(404, []byte("ref: refs/heads/main")) || MatchDotGitHead(200, append([]byte("ref: refs/heads/"), bytes.Repeat([]byte("x"), 1100)...)) {
		t.Error("non-200 or oversized HEAD matched")
	}
}

func TestStripUserinfo(t *testing.T) {
	cases := []struct {
		in, url string
		secret  bool
	}{
		{"https://git.example.invalid/a.git", "https://git.example.invalid/a.git", false},
		{"https://tokenvalue123@git.example.invalid/a.git", "https://git.example.invalid/a.git", true},
		{"https://u:p@git.example.invalid/a.git", "https://git.example.invalid/a.git", true},
		{"git@git.example.invalid:team/a.git", "git@git.example.invalid:team/a.git", false},
		{"ssh://git@git.example.invalid/a.git", "ssh://git@git.example.invalid/a.git", false},
		{"https://u:p%zz@git.example.invalid/a.git", "https://git.example.invalid/a.git", true},
		// No host and a `//` path: stripped, it would read back as a host.
		{"//tok@//evil.invalid/x", "", true},
	}
	for _, c := range cases {
		s := StripUserinfo(c.in)
		if s.URL != c.url || s.HadSecret != c.secret {
			t.Errorf("%s: %+v", c.in, s)
		}
		if c.secret && (s.Masked == "" || strings.Contains(s.Masked, "tokenvalue123")) {
			t.Errorf("%s: masked = %q", c.in, s.Masked)
		}
	}
}

func TestIdentify(t *testing.T) {
	giteaHTML := []byte(`<html><head><meta name="author" content="Gitea - Git with a cup of tea"></head></html>`)
	cfHdrStatus, cfHdr := readHdr(t, "gitlab_cloudflare_challenge_403.hdr")
	cases := []struct {
		name    string
		hints   []Product
		routes  map[string]http.HandlerFunc
		product Product
		state   State
		version string
		sent    int64
	}{
		{"gitea open", nil, map[string]http.HandlerFunc{
			"/":               func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(giteaHTML) },
			"/api/v1/version": func(w http.ResponseWriter, _ *http.Request) { jsonReply(w, 200, []byte(`{"version":"1.22.3"}`)) },
			"/api/v1/repos/search": func(w http.ResponseWriter, _ *http.Request) {
				jsonReply(w, 200, readTestdata(t, "gitea_repos_search.SYNTHETIC.json"))
			},
		}, ProductGitea, StateOpen, "1.22.3", 3},
		{"jenkins login required", nil, map[string]http.HandlerFunc{
			"/": func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Jenkins", "2.580.3")
				w.WriteHeader(403)
			},
		}, ProductJenkins, StateLoginRequired, "2.580.3", 1},
		{"waf challenge", []Product{ProductGitLab}, map[string]http.HandlerFunc{
			"/": func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Cf-Mitigated", cfHdr.Get("Cf-Mitigated"))
				w.WriteHeader(cfHdrStatus)
			},
		}, ProductNone, StateBlocked, "", 1},
		{"no marker, hints miss", []Product{ProductSonarQube, ProductNexus, ProductArtifactory}, map[string]http.HandlerFunc{
			"/": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<title>Welcome</title>")) },
		}, ProductNone, StateUnknown, "", 3},
		{"no marker, second hint confirms", []Product{ProductGerrit, ProductSonarQube}, map[string]http.HandlerFunc{
			"/": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<title>Welcome</title>")) },
			"/api/system/status": func(w http.ResponseWriter, _ *http.Request) {
				jsonReply(w, 200, readTestdata(t, "sonar_system_status.json"))
			},
		}, ProductSonarQube, StateUnknown, "8.0.0.119314", 3},
		{"unverified marker alone is a hint", nil, map[string]http.HandlerFunc{
			"/": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<gr-app></gr-app>")) },
		}, ProductNone, StateUnknown, "", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, cnt, base := listClient(t, serve(tc.routes), Options{})
			host := strings.TrimPrefix(base, "http://")
			svc, err := identifyHTTP(t, c, host, tc.hints)
			if err != nil {
				t.Fatal(err)
			}
			if svc.Product != tc.product || svc.State != tc.state || svc.Version != tc.version || cnt.n.Load() != tc.sent {
				t.Fatalf("got %+v sent=%d", svc, cnt.n.Load())
			}
			if cnt.n.Load() > 3 {
				t.Fatal("more than three requests to identify a service")
			}
			if tc.name == "unverified marker alone is a hint" && svc.Data["hint"] == "" {
				t.Fatal("an unconfirmed marker must be kept as a hint")
			}
			if tc.state == StateBlocked {
				if _, err := c.Do(context.Background(), Request{URL: base + "/again"}); !errors.Is(err, ErrHostStopped) {
					t.Fatalf("a blocked host got another request, or the stop is not ErrHostStopped: %v", err)
				}
			}
		})
	}
}

// identifyHTTP runs Identify against a plain-HTTP test server. Identify starts
// with https, which the test server does not speak, so the origin is probed
// over http by giving the steps an http origin: the same code path minus TLS.
func identifyHTTP(t *testing.T, c *Client, host string, hints []Product) (Service, error) {
	t.Helper()
	return identify(context.Background(), c, mustParse("http://"+host), hints)
}
