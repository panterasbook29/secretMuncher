package selfhosted

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Exposed .git detection (SPEC 11). The dump is deferred (REVIEW G3.11): this
// build detects the directory and reads remote URLs from its config only.
const (
	DotGitHeadPath   = "/.git/HEAD"
	DotGitConfigPath = "/.git/config"
	dotGitHeadMax    = 1 << 10
	DotGitConfigMax  = 64 << 10
)

var reDotGitHead = regexp.MustCompile(`^(?:ref: refs/\S+|[0-9a-f]{40}|[0-9a-f]{64})$`)

// MatchDotGitHead is true only for a real HEAD file: status 200, at most 1 KiB,
// not an HTML page (soft-404 pages answer 200 to any path), and a symbolic ref
// or a SHA-1 or SHA-256 object id. Reftable repositories hold the literal
// `ref: refs/heads/.invalid`, which still counts as exposed.
func MatchDotGitHead(status int, body []byte) bool {
	if status != http.StatusOK || len(body) > dotGitHeadMax || looksHTML(body) {
		return false
	}
	return reDotGitHead.Match(bytes.TrimSpace(body))
}

// DotGitHeadState maps a HEAD answer that did not match. 401 and 403 mean the
// directory is there but protected: recorded as blocked, not as a finding.
func DotGitHeadState(status int) (State, bool) {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return StateBlocked, true
	}
	return "", false
}

// DotGitRemote is one `[remote "<name>"]` url or pushurl.
type DotGitRemote struct {
	Name string
	Key  string // url or pushurl
	URL  StrippedURL
}

// ParseDotGitConfig reads remote URLs from an exposed .git/config: status 200,
// not HTML, and a [core] section. Each URL has its userinfo stripped. A URL
// that carried a credential comes back with HadSecret set and a masked form,
// which the caller stores as a lead finding. The credential is never used.
func ParseDotGitConfig(status int, body []byte) (remotes []DotGitRemote, ok bool) {
	if status != http.StatusOK || len(body) > DotGitConfigMax || looksHTML(body) {
		return nil, false
	}
	var section, sub string
	sawCore := false
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 4096), DotGitConfigMax)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			section, sub = parseSection(line)
			if section == "core" {
				sawCore = true
			}
			continue
		}
		if section != "remote" {
			continue
		}
		k, v, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if k != "url" && k != "pushurl" {
			continue
		}
		if v = configValue(v); v != "" {
			remotes = append(remotes, DotGitRemote{Name: sub, Key: k, URL: StripUserinfo(v)})
		}
	}
	if !sawCore {
		return nil, false
	}
	return remotes, true
}

// DotGit is what the `.git` check found on one origin.
type DotGit struct {
	Exposed bool
	// State is StateOpen when HEAD matched, StateBlocked when the directory
	// answered 401 or 403, StateUnknown otherwise.
	State State
	// ConfigRead is set when .git/config was fetched and had a [core] section.
	ConfigRead bool
	// ConfigTruncated is set when the config hit DotGitConfigMax. Remotes past
	// the cap are missing, so the caller writes a gap.
	ConfigTruncated bool
	Remotes         []DotGitRemote
	Evidence        []string // request URLs (no query) that proved it
}

// DetectDotGit sends GET /.git/HEAD and, only when that matched, GET
// /.git/config (SPEC 11: one or two requests). Nothing else under /.git/ is
// requested: the dump is deferred.
func DetectDotGit(ctx context.Context, d Doer, origin *url.URL) (DotGit, error) {
	out := DotGit{State: StateUnknown}
	r, err := d.Do(ctx, Request{URL: origin.String() + DotGitHeadPath, Accept: "text/plain", MaxBytes: dotGitHeadMax + 1})
	if err != nil {
		return out, err
	}
	if !MatchDotGitHead(r.Status, r.Body) {
		if st, ok := DotGitHeadState(r.Status); ok {
			out.State = st
			out.Evidence = append(out.Evidence, LogURL(mustParse(r.URL)))
		}
		return out, nil
	}
	out.Exposed, out.State = true, StateOpen
	out.Evidence = append(out.Evidence, LogURL(mustParse(r.URL)))
	r, err = d.Do(ctx, Request{URL: origin.String() + DotGitConfigPath, Accept: "text/plain", MaxBytes: DotGitConfigMax})
	if err != nil {
		return out, err
	}
	remotes, ok := ParseDotGitConfig(r.Status, r.Body)
	if ok {
		out.ConfigRead, out.ConfigTruncated, out.Remotes = true, r.Truncated, remotes
		out.Evidence = append(out.Evidence, LogURL(mustParse(r.URL)))
	}
	return out, nil
}

// parseSection reads `[name]`, `[name "sub"]` and the old `[name.sub]` form.
func parseSection(line string) (section, sub string) {
	end := strings.LastIndexByte(line, ']')
	if end < 1 {
		return "", ""
	}
	inner := strings.TrimSpace(line[1:end])
	if name, rest, found := strings.Cut(inner, " "); found {
		return strings.ToLower(name), strings.Trim(strings.TrimSpace(rest), `"`)
	}
	if name, rest, found := strings.Cut(inner, "."); found {
		return strings.ToLower(name), rest
	}
	return strings.ToLower(inner), ""
}

// configValue trims a value, drops a trailing comment and outer quotes.
func configValue(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, `"`) {
		if end := strings.IndexByte(v[1:], '"'); end >= 0 {
			return v[1 : end+1]
		}
		return strings.Trim(v, `"`)
	}
	if i := strings.IndexAny(v, "#;"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v
}
