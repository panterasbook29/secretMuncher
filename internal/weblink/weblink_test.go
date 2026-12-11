package weblink

import (
	"net/url"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/store"
)

const (
	sha  = "0123456789abcdef0123456789abcdef01234567"
	sha2 = "89abcdef0123456789abcdef0123456789abcdef"
)

func repo(platform, key, label string, data map[string]any) store.Entity {
	return store.Entity{Kind: "repo", Platform: platform, Key: key, Label: label, Data: data}
}

func TestLocation(t *testing.T) {
	gh := repo("github", "acme/widgets", "Acme/Widgets", nil)
	sh := func(product, key string, data map[string]any) store.Entity {
		return repo("selfhosted:"+product, key, key, data)
	}
	artifacts := map[string]any{"artifact": "npm", "commits": map[string]any{
		sha:  map[string]any{"v": "1.1.0"},
		sha2: map[string]any{"v": "2.0.0-beta.1"},
	}}
	pypiData := map[string]any{"artifact": "pypi", "commits": map[string]any{
		sha:  map[string]any{"v": "1.0", "src": "https://files.pythonhosted.org/packages/ab/cd/0123/demo-1.0.tar.gz", "prefix": "demo-1.0"},
		sha2: map[string]any{"v": "1.1", "src": "https://files.pythonhosted.org/packages/ef/01/4567/demo-1.1-py3-none-any.whl"},
	}}
	ghaData := map[string]any{"artifact": "gha", "commits": map[string]any{
		sha:  map[string]any{"run_id": float64(9876543210), "attempt": float64(2), "jobs": map[string]any{"build": float64(456)}, "steps": map[string]any{"deploy.yml/build.txt": float64(3)}},
		sha2: map[string]any{"run_id": 77},
	}}
	cases := []struct {
		name  string
		repo  store.Entity
		f     store.Finding
		want  string
		exact bool
	}{
		// GitHub: today's links, unchanged.
		{"github line", gh, store.Finding{Commit: sha, File: "src/app.py", Line: 12}, "https://github.com/Acme/Widgets/blob/" + sha + "/src/app.py#L12", true},
		{"github no line", gh, store.Finding{Commit: sha, File: "src/app.py"}, "https://github.com/Acme/Widgets/blob/" + sha + "/src/app.py", false},
		{"github spaces hash query", gh, store.Finding{Commit: sha, File: "dir one/a#b?c.txt", Line: 3}, "https://github.com/Acme/Widgets/blob/" + sha + "/dir%20one/a%23b%3Fc.txt#L3", true},
		{"github quote paren newline", gh, store.Finding{Commit: sha, File: "a\"b)c\nd.txt", Line: 1}, "https://github.com/Acme/Widgets/blob/" + sha + "/a%22b%29c%0Ad.txt#L1", true},
		{"github non-ascii", gh, store.Finding{Commit: sha, File: "conf/é.env", Line: 1}, "https://github.com/Acme/Widgets/blob/" + sha + "/conf/%C3%A9.env#L1", true},
		{"github javascript path", gh, store.Finding{Commit: sha, File: "javascript:alert(1)", Line: 1}, "https://github.com/Acme/Widgets/blob/" + sha + "/javascript:alert%281%29#L1", true},
		{"github csv row link", gh, store.Finding{Commit: sha, File: "data/users.CSV", Line: 4}, "https://github.com/Acme/Widgets/blob/" + sha + "/data/users.CSV#L4", true},
		{"github notebook not exact", gh, store.Finding{Commit: sha, File: "nb/a.ipynb", Line: 4}, "https://github.com/Acme/Widgets/blob/" + sha + "/nb/a.ipynb#L4", false},
		{"gitlab csv plain", repo("gitlab", "grp/proj", "", nil), store.Finding{Commit: sha, File: "users.csv", Line: 4}, "https://gitlab.com/grp/proj/-/blob/" + sha + "/users.csv?plain=1#L4", true},
		{"github markdown not exact", gh, store.Finding{Commit: sha, File: "README.md", Line: 4}, "https://github.com/Acme/Widgets/blob/" + sha + "/README.md#L4", false},
		{"github no commit", gh, store.Finding{File: "a.txt", Line: 1}, "", false},
		{"github non-hex commit", gh, store.Finding{Commit: "HEAD", File: "a.txt", Line: 1}, "", false},
		{"github short commit", gh, store.Finding{Commit: sha[:12], File: "a.txt", Line: 1}, "", false},
		{"github upper-case commit", gh, store.Finding{Commit: strings.ToUpper(sha), File: "a.txt", Line: 1}, "", false},
		{"github sha256 commit", gh, store.Finding{Commit: sha + sha[:24], File: "a.txt", Line: 1}, "https://github.com/Acme/Widgets/blob/" + sha + sha[:24] + "/a.txt#L1", true},
		{"github dot segment", gh, store.Finding{Commit: sha, File: "../../evil", Line: 1}, "https://github.com/Acme/Widgets/commit/" + sha, false},
		{"github no file", gh, store.Finding{Commit: sha, Line: 1}, "https://github.com/Acme/Widgets/commit/" + sha, false},
		{"github hostile label", repo("github", "a/b", "a/b)\"x", nil), store.Finding{Commit: sha, File: "f", Line: 1}, "https://github.com/a/b%29%22x/blob/" + sha + "/f#L1", true},
		{"github label with three segments", repo("github", "a/b", "a/b/c", nil), store.Finding{Commit: sha, File: "f", Line: 1}, "", false},
		{"github wiki", repo("github", "acme/widgets#wiki", "Acme/Widgets (wiki)", nil), store.Finding{Commit: sha, File: "Home.md", Line: 2}, "https://github.com/acme/widgets/wiki", false},

		{"gist", repo("gist", "abc123", "jdoe/abc123", map[string]any{"url": "https://gist.github.com/abc123"}), store.Finding{Commit: sha, File: "x.sh", Line: 2}, "https://gist.github.com/abc123/" + sha, false},
		{"gist dotted file name", repo("gist", "abc123", "jdoe/abc123", map[string]any{"url": "https://gist.github.com/jdoe/abc123"}), store.Finding{Commit: sha, File: "app.config.v2.json", Line: 5}, "https://gist.github.com/jdoe/abc123/" + sha, false},
		{"gist no url", repo("gist", "abc123", "x", nil), store.Finding{Commit: sha}, "", false},
		{"gist other host", repo("gist", "abc123", "x", map[string]any{"url": "https://evil.example/abc123"}), store.Finding{Commit: sha}, "", false},
		{"gist javascript url", repo("gist", "abc123", "x", map[string]any{"url": "javascript:alert(1)"}), store.Finding{Commit: sha}, "", false},
		{"gist userinfo url", repo("gist", "abc123", "x", map[string]any{"url": "https://u:p@gist.github.com/abc123"}), store.Finding{Commit: sha}, "", false},
		{"gist non-hex", repo("gist", "abc123", "x", map[string]any{"url": "https://gist.github.com/abc123"}), store.Finding{Commit: "zz"}, "", false},

		{"gitlab subgroups", repo("gitlab", "grp/sub/proj", "grp/sub/proj", nil), store.Finding{Commit: sha, File: "config/db.yml", Line: 7}, "https://gitlab.com/grp/sub/proj/-/blob/" + sha + "/config/db.yml#L7", true},
		{"gitlab markdown plain", repo("gitlab", "grp/proj", "", nil), store.Finding{Commit: sha, File: "docs/README.md", Line: 7}, "https://gitlab.com/grp/proj/-/blob/" + sha + "/docs/README.md?plain=1#L7", true},
		{"gitlab markdown no line", repo("gitlab", "grp/proj", "", nil), store.Finding{Commit: sha, File: "README.md"}, "https://gitlab.com/grp/proj/-/blob/" + sha + "/README.md", false},
		{"gitlab one segment", repo("gitlab", "proj", "", nil), store.Finding{Commit: sha, File: "a", Line: 1}, "", false},
		{"gitlab wiki", repo("gitlab", "grp/proj#wiki", "", nil), store.Finding{Commit: sha, File: "home.md", Line: 1}, "https://gitlab.com/grp/proj/-/wikis/home", false},

		{"codeberg", repo("codeberg", "forgejo/forgejo", "", nil), store.Finding{Commit: sha, File: "main.go", Line: 9}, "https://codeberg.org/forgejo/forgejo/src/commit/" + sha + "/main.go#L9", true},
		{"codeberg display source", repo("codeberg", "o/r", "", nil), store.Finding{Commit: sha, File: "README.md", Line: 9}, "https://codeberg.org/o/r/src/commit/" + sha + "/README.md?display=source#L9", true},
		{"codeberg three segments", repo("codeberg", "o/r/x", "", nil), store.Finding{Commit: sha, File: "a", Line: 1}, "", false},

		{"bitbucket", repo("bitbucket", "ws/slug", "", nil), store.Finding{Commit: sha, File: "app/settings.py", Line: 5}, "https://bitbucket.org/ws/slug/src/" + sha + "/app/settings.py#lines-5", true},
		{"bitbucket markdown", repo("bitbucket", "ws/slug", "", nil), store.Finding{Commit: sha, File: "README.md", Line: 5}, "https://bitbucket.org/ws/slug/src/" + sha + "/README.md#lines-5", false},

		{"hf model", repo("huggingface", "models/org/bert-tiny", "", nil), store.Finding{Commit: sha, File: "config.json", Line: 2}, "https://huggingface.co/org/bert-tiny/blob/" + sha + "/config.json#L2", true},
		{"hf legacy model", repo("huggingface", "models/gpt2", "", nil), store.Finding{Commit: sha, File: "config.json", Line: 2}, "https://huggingface.co/gpt2/blob/" + sha + "/config.json#L2", true},
		{"hf dataset", repo("huggingface", "datasets/org/data", "", nil), store.Finding{Commit: sha, File: "load.py", Line: 2}, "https://huggingface.co/datasets/org/data/blob/" + sha + "/load.py#L2", true},
		{"hf space markdown", repo("huggingface", "spaces/org/app", "", nil), store.Finding{Commit: sha, File: "README.md", Line: 2}, "https://huggingface.co/spaces/org/app/blob/" + sha + "/README.md?code=true#L2", true},
		{"hf unknown type", repo("huggingface", "org/model", "", nil), store.Finding{Commit: sha, File: "a", Line: 2}, "", false},

		{"selfhosted gitlab api base", sh("gitlab", "git.acme.test/grp/proj", map[string]any{"web_url": "https://git.acme.test/grp/proj"}), store.Finding{Commit: sha, File: "a.env", Line: 1}, "https://git.acme.test/grp/proj/-/blob/" + sha + "/a.env#L1", true},
		{"selfhosted gitlab sub-path", sh("gitlab", "git.acme.test/grp/proj", map[string]any{"web_url": "https://git.acme.test/gitlab/grp/proj/"}), store.Finding{Commit: sha, File: "a.env", Line: 1}, "https://git.acme.test/gitlab/grp/proj/-/blob/" + sha + "/a.env#L1", true},
		{"selfhosted gitlab foreign base", sh("gitlab", "git.acme.test/grp/proj", map[string]any{"web_url": "https://evil.example/grp/proj"}), store.Finding{Commit: sha, File: "a.env", Line: 1}, "https://git.acme.test/grp/proj/-/blob/" + sha + "/a.env#L1", false},
		{"selfhosted gitlab http base", sh("gitlab", "git.acme.test/grp/proj", map[string]any{"web_url": "http://git.acme.test/grp/proj"}), store.Finding{Commit: sha, File: "a.env", Line: 1}, "https://git.acme.test/grp/proj/-/blob/" + sha + "/a.env#L1", false},
		{"selfhosted gitea port", sh("gitea", "git.acme.test:3000/o/r", map[string]any{"url": "https://git.acme.test:3000/o/r"}), store.Finding{Commit: sha, File: "a.md", Line: 1}, "https://git.acme.test:3000/o/r/src/commit/" + sha + "/a.md?display=source#L1", true},
		{"selfhosted forgejo", sh("forgejo", "code.acme.test/o/r", nil), store.Finding{Commit: sha, File: "a", Line: 1}, "https://code.acme.test/o/r/src/commit/" + sha + "/a#L1", false},
		{"selfhosted gogs", sh("gogs", "gogs.acme.test/o/r", map[string]any{"url": "https://gogs.acme.test/o/r"}), store.Finding{Commit: sha, File: "a", Line: 1}, "https://gogs.acme.test/o/r/src/" + sha + "/a#L1", false},
		{"selfhosted bad host", sh("gitea", "bad host/o/r", nil), store.Finding{Commit: sha, File: "a", Line: 1}, "", false},
		{"selfhosted userinfo host", sh("gitea", "u@h.test/o/r", nil), store.Finding{Commit: sha, File: "a", Line: 1}, "", false},
		{"selfhosted jenkins", sh("jenkins", "ci.acme.test/job/x", nil), store.Finding{Commit: sha, File: "a", Line: 1}, "", false},
		{"unknown platform", repo("sourceforge", "o/r", "", nil), store.Finding{Commit: sha, File: "a", Line: 1}, "", false},

		{"npm version code tab", repo("npm", "demo-widget", "", artifacts), store.Finding{Commit: sha, File: "dist/app.min.js", Line: 1}, "https://www.npmjs.com/package/demo-widget/v/1.1.0?activeTab=code", false},
		{"npm scoped", repo("npm", "@acme/Widget", "", artifacts), store.Finding{Commit: sha2, File: "index.js", Line: 1}, "https://www.npmjs.com/package/@acme/Widget/v/2.0.0-beta.1?activeTab=code", false},
		{"npm unknown commit", repo("npm", "demo-widget", "", artifacts), store.Finding{Commit: "x", File: "a"}, "https://www.npmjs.com/package/demo-widget", false},
		{"npm bad name", repo("npm", "a/b", "", artifacts), store.Finding{Commit: sha}, "", false},

		{"pypi sdist inspector", repo("pypi", "demo", "", pypiData), store.Finding{Commit: sha, File: "demo/settings.py", Line: 8}, "https://inspector.pypi.io/project/demo/1.0/packages/ab/cd/0123/demo-1.0.tar.gz/demo-1.0/demo/settings.py#line.8", false},
		{"pypi wheel inspector", repo("pypi", "demo", "", pypiData), store.Finding{Commit: sha2, File: "demo/__init__.py", Line: 1}, "https://inspector.pypi.io/project/demo/1.1/packages/ef/01/4567/demo-1.1-py3-none-any.whl/demo/__init__.py#line.1", false},
		{"pypi no src", repo("pypi", "demo", "", map[string]any{"artifact": "pypi", "commits": map[string]any{sha: map[string]any{"v": "2.0"}}}), store.Finding{Commit: sha, File: "a.py", Line: 1}, "https://pypi.org/project/demo/2.0/", false},
		{"pypi foreign src", repo("pypi", "demo", "", map[string]any{"artifact": "pypi", "commits": map[string]any{sha: map[string]any{"v": "2.0", "src": "https://evil.example/packages/x.tgz"}}}), store.Finding{Commit: sha, File: "a.py", Line: 1}, "https://pypi.org/project/demo/2.0/", false},

		{"gha job step", repo("gha", "acme/api", "", ghaData), store.Finding{Commit: sha, File: "deploy.yml/build.txt", Line: 40}, "https://github.com/acme/api/actions/runs/9876543210/job/456#step:3:40", false},
		{"gha unknown job", repo("gha", "acme/api", "", ghaData), store.Finding{Commit: sha, File: "deploy.yml/test.txt", Line: 40}, "https://github.com/acme/api/actions/runs/9876543210/attempts/2", false},
		{"gha run only", repo("gha", "acme/api", "", ghaData), store.Finding{Commit: sha2, File: "ci.yml/lint.txt", Line: 1}, "https://github.com/acme/api/actions/runs/77", false},
		{"gha step file without job id", repo("gha", "acme/api", "", ghaData), store.Finding{Commit: sha, File: "deploy.yml/3_Run tests.txt", Line: 2}, "https://github.com/acme/api/actions/runs/9876543210/attempts/2", false},
		// Logs expire, so even an old run with a known job and step is never exact.
		{"gha old run never exact", repo("gha", "acme/api", "", map[string]any{"artifact": "gha", "commits": map[string]any{sha: map[string]any{
			"run_id": 1, "jobs": map[string]any{"build": 2}, "steps": map[string]any{"ci.yml/build.txt": 4}}}}), store.Finding{Commit: sha, File: "ci.yml/build.txt", Line: 7, Date: "2019-01-01T00:00:00Z"}, "https://github.com/acme/api/actions/runs/1/job/2#step:4:7", false},
		{"gha unknown run", repo("gha", "acme/api", "", ghaData), store.Finding{Commit: "x", File: "ci.yml/lint.txt", Line: 1}, "https://github.com/acme/api/actions", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, exact := Location(c.repo, c.f)
			if got != c.want || exact != c.exact {
				t.Errorf("Location = %q, %v; want %q, %v", got, exact, c.want, c.exact)
			}
			checkURL(t, got)
		})
	}
}

// checkURL: every link is https, parses, and holds nothing that ends a
// Markdown link, an HTML attribute or a CSV cell.
func checkURL(t *testing.T, u string) {
	t.Helper()
	if u == "" {
		return
	}
	if !strings.HasPrefix(u, "https://") {
		t.Errorf("%q is not https", u)
	}
	if strings.ContainsAny(u, " \t\r\n\"'<>()`\\|") {
		t.Errorf("%q holds a character that needs escaping", u)
	}
	if p, err := url.Parse(u); err != nil || p.Scheme != "https" || p.User != nil || p.Host == "" {
		t.Errorf("%q does not parse as an https URL without userinfo", u)
	}
}

func TestCommit(t *testing.T) {
	cases := []struct {
		repo  store.Entity
		sha   string
		want  string
		exact bool
	}{
		{repo("github", "acme/widgets", "Acme/Widgets", nil), sha, "https://github.com/Acme/Widgets/commit/" + sha, true},
		{repo("github", "acme/widgets", "Acme/Widgets", nil), "main", "", false},
		{repo("github", "acme/widgets#wiki", "", nil), sha, "", false},
		{repo("gitlab", "g/s/p", "", nil), sha, "https://gitlab.com/g/s/p/-/commit/" + sha, true},
		{repo("codeberg", "o/r", "", nil), sha, "https://codeberg.org/o/r/commit/" + sha, true},
		{repo("bitbucket", "ws/r", "", nil), sha, "https://bitbucket.org/ws/r/commits/" + sha, true},
		{repo("huggingface", "datasets/o/d", "", nil), sha, "https://huggingface.co/datasets/o/d/commit/" + sha, true},
		{repo("selfhosted:gitlab", "h.test/g/p", "", nil), sha, "https://h.test/g/p/-/commit/" + sha, false},
		{repo("npm", "w", "", map[string]any{"commits": map[string]any{sha: map[string]any{"v": "1.0.0"}}}), sha, "https://www.npmjs.com/package/w/v/1.0.0?activeTab=code", false},
		{repo("pypi", "w", "", map[string]any{"commits": map[string]any{sha: map[string]any{"v": "1.0.0"}}}), sha, "https://pypi.org/project/w/1.0.0/", false},
		{repo("gha", "o/r", "", map[string]any{"commits": map[string]any{sha: map[string]any{"run_id": 5, "attempt": 1}}}), sha, "https://github.com/o/r/actions/runs/5/attempts/1", false},
	}
	for _, c := range cases {
		got, exact := Commit(c.repo, c.sha)
		if got != c.want || exact != c.exact {
			t.Errorf("Commit(%s:%s, %s) = %q, %v; want %q, %v", c.repo.Platform, c.repo.Key, c.sha, got, exact, c.want, c.exact)
		}
		checkURL(t, got)
	}
}

func TestRepo(t *testing.T) {
	cases := []struct {
		repo  store.Entity
		want  string
		exact bool
	}{
		{repo("github", "acme/widgets", "Acme/Widgets", nil), "https://github.com/Acme/Widgets", true},
		{repo("github", "acme/widgets#wiki", "Acme/Widgets (wiki)", nil), "https://github.com/acme/widgets/wiki", false},
		{repo("gist", "abc", "", map[string]any{"url": "https://gist.github.com/abc"}), "https://gist.github.com/abc", true},
		{repo("gitlab", "g/s/p", "", nil), "https://gitlab.com/g/s/p", true},
		{repo("codeberg", "o/r", "", nil), "https://codeberg.org/o/r", true},
		{repo("bitbucket", "ws/r", "", nil), "https://bitbucket.org/ws/r", true},
		{repo("huggingface", "models/o/m", "", nil), "https://huggingface.co/o/m", true},
		{repo("huggingface", "spaces/o/s", "", nil), "https://huggingface.co/spaces/o/s", true},
		{repo("npm", "@scope/name", "", nil), "https://www.npmjs.com/package/@scope/name", true},
		{repo("pypi", "zope-interface", "", nil), "https://pypi.org/project/zope-interface/", true},
		{repo("gha", "o/r", "", nil), "https://github.com/o/r/actions", true},
		{repo("selfhosted:gitea", "h.test/o/r", "", map[string]any{"url": "https://h.test/o/r"}), "https://h.test/o/r", true},
		{repo("selfhosted:gitea", "h.test/o/r", "", nil), "https://h.test/o/r", false},
		{repo("github", "a/..", "a/..", nil), "", false},
		{repo("gitlab", "g/%2e%2e", "", nil), "https://gitlab.com/g/%252e%252e", true},
	}
	for _, c := range cases {
		got, exact := Repo(c.repo)
		if got != c.want || exact != c.exact {
			t.Errorf("Repo(%s:%s) = %q, %v; want %q, %v", c.repo.Platform, c.repo.Key, got, exact, c.want, c.exact)
		}
		checkURL(t, got)
	}
}

func TestAccount(t *testing.T) {
	cases := []struct {
		platform, handle string
		data             map[string]any
		want             string
		exact            bool
	}{
		{"github", "jdoe", nil, "https://github.com/jdoe", true},
		{"gist", "jdoe", nil, "https://github.com/jdoe", true},
		{"gha", "jdoe", nil, "https://github.com/jdoe", true},
		{"gitlab", "jdoe", nil, "https://gitlab.com/jdoe", true},
		{"codeberg", "jdoe", nil, "https://codeberg.org/jdoe", true},
		{"bitbucket", "ws", nil, "https://bitbucket.org/ws/", true},
		{"huggingface", "jdoe", nil, "https://huggingface.co/jdoe", true},
		{"npm", "jdoe", nil, "https://www.npmjs.com/~jdoe", true},
		{"pypi", "jdoe", nil, "https://pypi.org/user/jdoe/", true},
		{"selfhosted:gitlab", "jdoe", map[string]any{"web_url": "https://git.acme.test/jdoe"}, "https://git.acme.test/jdoe", true},
		{"selfhosted:gitea", "jdoe", map[string]any{"host": "git.acme.test:3000"}, "https://git.acme.test:3000/jdoe", false},
		{"selfhosted:gitea", "jdoe", map[string]any{"url": "javascript:alert(1)"}, "", false},
		{"selfhosted:gitlab", "jdoe", map[string]any{"web_url": "https://evil.example/jdoe", "host": "git.acme.test"}, "https://git.acme.test/jdoe", false},
		{"selfhosted:gitlab", "jdoe", map[string]any{"web_url": "https://GIT.acme.test/jdoe", "host": "git.acme.test"}, "https://GIT.acme.test/jdoe", true},
		{"github", "a/b", nil, "", false},
		{"github", "..", nil, "", false},
		{"github", "", nil, "", false},
		{"github", "a b)", nil, "https://github.com/a%20b%29", true},
		{"myspace", "jdoe", nil, "", false},
	}
	for _, c := range cases {
		got, exact := Account(c.platform, c.handle, c.data)
		if got != c.want || exact != c.exact {
			t.Errorf("Account(%s, %q) = %q, %v; want %q, %v", c.platform, c.handle, got, exact, c.want, c.exact)
		}
		checkURL(t, got)
	}
}

func TestVersion(t *testing.T) {
	commits := map[string]any{
		sha:  map[string]any{"v": "1.2.3"},
		sha2: map[string]any{"run_id": float64(42), "attempt": float64(3)},
	}
	cases := []struct {
		data map[string]any
		sha  string
		want string
	}{
		{map[string]any{"artifact": "npm", "commits": commits}, sha, "1.2.3"},
		{map[string]any{"artifact": "gha", "commits": commits}, sha2, "run 42 attempt 3"},
		{map[string]any{"artifact": "gha", "commits": map[string]any{sha: map[string]any{"run_id": "7", "attempt": 1}}}, sha, "run 7"},
		{map[string]any{"artifact": "npm", "commits": commits}, "missing", ""},
		{map[string]any{"commits": commits}, sha, ""}, // real git: no version
		{nil, sha, ""},
	}
	for _, c := range cases {
		if got := Version(repo("npm", "x", "", c.data), c.sha); got != c.want {
			t.Errorf("Version(%v, %s) = %q, want %q", c.data, c.sha, got, c.want)
		}
	}
}

func TestSafeBase(t *testing.T) {
	for _, raw := range []string{
		"http://h.test/x", "https://", "https:///x", "https://u@h.test/x", "https://h.test/x?q=1", "https://h.test/x#f",
		"https://h.test/a/../b", "https://h.test/a/%2e%2e/b", "https://h.test/x\"y", "https://h.test/x)y", "https://h.test/x y",
		"https://h_test/x", "javascript://h.test/%0aalert(1)", "HTTPS://h.test/x", "https://h.test/%zz", "https://[0]/x", "https://[fe80::1%25eth0]/x",
	} {
		if b, ok := safeBase(raw); ok {
			t.Errorf("safeBase(%q) = %q, want refused", raw, b)
		}
	}
	for raw, want := range map[string]string{
		"https://h.test/x/":          "https://h.test/x",
		"https://h.test:8443/g/p":    "https://h.test:8443/g/p",
		"https://[2001:db8::1]/g/p":  "https://[2001:db8::1]/g/p",
		"https://h.test/a%20b/c":     "https://h.test/a%20b/c",
		"https://gist.github.com/ab": "https://gist.github.com/ab",
	} {
		if b, ok := safeBase(raw); !ok || b != want {
			t.Errorf("safeBase(%q) = %q, %v; want %q", raw, b, ok, want)
		}
	}
}

func TestGitHubHead(t *testing.T) {
	for _, c := range []struct {
		full, file, want string
		ok               bool
	}{
		{"octocat/hello", "src/a b.go", "https://github.com/octocat/hello/blob/HEAD/src/a%20b.go", true},
		{"octocat/hello", "docs/x#y?z.md", "https://github.com/octocat/hello/blob/HEAD/docs/x%23y%3Fz.md", true},
		{"octocat", "a.go", "", false},
		{"octocat/hello/extra", "a.go", "", false},
		{"octocat/hello", "../../etc/passwd", "", false},
	} {
		got, ok := GitHubHead(c.full, c.file)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("GitHubHead(%q, %q) = %q, %v, want %q, %v", c.full, c.file, got, ok, c.want, c.ok)
		}
	}
}

// Forge keys are lower case. Links use the label when it is the same path in
// the forge's own case, and never a display name.
func TestForgeLinksKeepCase(t *testing.T) {
	for _, c := range []struct {
		platform, key, label, want string
	}{
		{"gitlab", "acme/sub/tool", "Acme/Sub/Tool", "https://gitlab.com/Acme/Sub/Tool"},
		{"gitlab", "acme/tool", "Acme Tool 2", "https://gitlab.com/acme/tool"},
		{"gitlab", "acme/tool", "", "https://gitlab.com/acme/tool"},
		{"codeberg", "acme/tool", "Acme/Tool", "https://codeberg.org/Acme/Tool"},
		{"bitbucket", "acme/tool", "other/repo", "https://bitbucket.org/acme/tool"},
		{"huggingface", "models/acme/bert", "Acme/BERT", "https://huggingface.co/Acme/BERT"},
		{"huggingface", "datasets/acme/set", "datasets/Acme/Set", "https://huggingface.co/datasets/Acme/Set"},
		{"huggingface", "spaces/acme/demo", "A demo", "https://huggingface.co/spaces/acme/demo"},
	} {
		got, ok := Repo(store.Entity{Kind: "repo", Platform: c.platform, Key: c.key, Label: c.label})
		if !ok || got != c.want {
			t.Errorf("Repo(%s %q label %q) = %q, %v, want %q", c.platform, c.key, c.label, got, ok, c.want)
		}
	}
}
