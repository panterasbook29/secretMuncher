package selfhosted

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"unicode"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
)

// Getter is the one call the list walkers make. *Client satisfies it, and so
// does the Getter of the forge packages built in parallel.
//
// The GitLab and Gitea page decoders below stay separate from the ones in
// internal/forge on purpose. An answer from a company's own host is trusted
// less than one from a public forge, and the walkers here enforce the
// same-origin, page cap and rate-limit rules that the safe client needs.
type Getter interface {
	Get(ctx context.Context, url string, headers map[string]string) (*fetch.Response, error)
}

// Doer is the full request call, for requests that need their own size cap or
// timeout (Jenkins console text). *Client satisfies it.
type Doer interface {
	Do(ctx context.Context, r Request) (*fetch.Response, error)
}

// linkRel returns the target of the Link header entry with the given rel.
func linkRel(h http.Header, rel string) string {
	for _, v := range h.Values("Link") {
		for len(v) > 0 {
			start := strings.IndexByte(v, '<')
			if start < 0 {
				break
			}
			end := strings.IndexByte(v[start:], '>')
			if end < 0 {
				break
			}
			target := v[start+1 : start+end]
			rest := v[start+end+1:]
			next := strings.IndexByte(rest, '<')
			params := rest
			if next >= 0 {
				params = rest[:next]
			}
			for _, p := range strings.Split(params, ";") {
				k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(k), "rel") {
					continue
				}
				for _, r := range strings.Fields(strings.Trim(strings.TrimSpace(val), `"`)) {
					if strings.EqualFold(r, rel) {
						return target
					}
				}
			}
			if next < 0 {
				break
			}
			v = rest[next:]
		}
	}
	return ""
}

// safeRepoPath rejects server-supplied repo paths that could leave a directory
// when they become a mirror path: empty, absolute, `.` or `..` components,
// backslashes, control characters. MirrorPath checks again. This is the first
// line, so a hostile name never reaches it. `?`, `#`, `%` and spaces never
// occur in GitLab or Gitea paths and would change a URL built from the path.
func safeRepoPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsAny(p, `\?#%`) || len(p) > 512 {
		return false
	}
	for _, r := range p {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// listStop maps a non-200 page to a state or a gap reason.
func listStop(status int, h http.Header) (State, string) {
	if status == http.StatusTooManyRequests || h.Get("Retry-After") != "" {
		return "", "rate limited"
	}
	if st, ok := authState(status, h); ok {
		return st, "present, login required"
	}
	return "", fmt.Sprintf("unexpected HTTP %d", status)
}
