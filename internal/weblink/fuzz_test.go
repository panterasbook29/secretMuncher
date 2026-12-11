package weblink

import (
	"net/url"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/store"
)

var fuzzPlatforms = []string{"github", "gist", "gitlab", "codeberg", "bitbucket", "huggingface", "npm", "pypi", "gha",
	"selfhosted:gitlab", "selfhosted:gitea", "selfhosted:forgejo", "selfhosted:gogs"}

// fuzzHosts are the only hosts a link may point to, besides the host of a
// self-hosted repo's own key.
var fuzzHosts = map[string]bool{"github.com": true, "gist.github.com": true, "gitlab.com": true, "codeberg.org": true,
	"bitbucket.org": true, "huggingface.co": true, "www.npmjs.com": true, "pypi.org": true, "inspector.pypi.io": true}

// FuzzLinks: whatever the key, label, path, commit or API data, a link is
// "" or an https URL on the platform's host (or the self-hosted key's host),
// without userinfo, dot segments or characters that end a Markdown link.
func FuzzLinks(f *testing.F) {
	f.Add(uint8(0), "acme/widgets", "Acme/Widgets", "src/a b#?.py", sha, 3, "https://gist.github.com/x", "")
	f.Add(uint8(9), "git.acme.test:3000/o/r", "", "README.md", sha, 1, "https://git.acme.test:3000/o/r", "")
	f.Add(uint8(7), "demo", "", "demo/x.py", sha, 1, "", "https://files.pythonhosted.org/packages/a/b/demo-1.0.tar.gz")
	f.Add(uint8(8), "o/r", "", "ci.yml/build.txt", sha, 1, "", "")
	f.Add(uint8(1), "x", "", "f", "zz", 0, "javascript:alert(1)", "")
	f.Fuzz(func(t *testing.T, p uint8, key, label, file, commit string, line int, dataURL, src string) {
		platform := fuzzPlatforms[int(p)%len(fuzzPlatforms)]
		data := map[string]any{"url": dataURL, "web_url": dataURL, "artifact": "x", "host": label,
			"commits": map[string]any{commit: map[string]any{"v": label, "src": src, "prefix": label, "run_id": float64(line),
				"jobs": map[string]any{label: float64(line)}, "steps": map[string]any{file: float64(line)}}}}
		e := store.Entity{Kind: "repo", Platform: platform, Key: key, Label: label, Data: data}
		keyHost, _, _ := strings.Cut(strings.ToLower(key), "/")
		check := func(what, u string, extraHost string) {
			if u == "" {
				return
			}
			pu, err := url.Parse(u)
			if err != nil || pu.Scheme != "https" || pu.User != nil {
				t.Fatalf("%s: %q is not a plain https URL", what, u)
			}
			if strings.ContainsAny(u, " \t\r\n\"'<>()`\\|") {
				t.Fatalf("%s: %q holds a character that needs escaping", what, u)
			}
			host := strings.ToLower(pu.Host)
			if !fuzzHosts[host] && host != keyHost && host != extraHost {
				t.Fatalf("%s: %q leaves the platform's hosts", what, u)
			}
			for _, seg := range strings.Split(pu.Path, "/") {
				if seg == "." || seg == ".." {
					t.Fatalf("%s: %q has a dot segment", what, u)
				}
			}
		}
		u, _ := Location(e, store.Finding{Commit: commit, File: file, Line: line})
		check("Location", u, "")
		u, _ = Commit(e, commit)
		check("Commit", u, "")
		u, _ = Repo(e)
		check("Repo", u, "")
		u, _ = Account(platform, label, data)
		extra := ""
		if strings.HasPrefix(platform, selfhostedPrefix) {
			// A self-hosted account links to its instance: data.host when
			// it is known, else the API URL.
			extra = strings.ToLower(label)
			if _, known := validHost(label); !known {
				if pu, err := url.Parse(dataURL); err == nil && u == strings.TrimRight(dataURL, "/") {
					extra = strings.ToLower(pu.Host)
				}
			}
		}
		check("Account", u, extra)
	})
}
