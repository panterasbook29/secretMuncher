package selfhosted

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/scan"
)

// effectivePort returns the explicit port or the scheme default.
func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return defaultPort(u.Scheme)
}

// hostPort is the lower-cased host plus the port when it is not the default.
func hostPort(u *url.URL) string {
	h := strings.ToLower(u.Hostname())
	p := u.Port()
	if p == "" || p == defaultPort(u.Scheme) {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return net.JoinHostPort(h, p)
}

func defaultPort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// Origin is scheme://host[:port] with the host lower-cased and a default port
// left out. It is the Service.Origin form.
func Origin(u *url.URL) string {
	return strings.ToLower(u.Scheme) + "://" + hostPort(u)
}

// SameOrigin reports whether two URLs share scheme, host and port. Pagination
// links, Jenkins job URLs and download URLs are only followed when this holds.
func SameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

// FollowLink resolves a server-supplied link against the page URL and returns
// it only when it stays on the probed origin and carries no userinfo.
func FollowLink(origin *url.URL, page *url.URL, link string) (*url.URL, error) {
	ref, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return nil, fmt.Errorf("parse link: %w", ErrCrossOrigin)
	}
	next := page.ResolveReference(ref)
	if next.User != nil {
		return nil, ErrUserinfo
	}
	if !SameOrigin(origin, next) {
		return nil, ErrCrossOrigin
	}
	return next, nil
}

// Rebase keeps the path and query of a server-supplied absolute URL and puts it
// on the probed origin. Products build these URLs from a configured base URL
// that often differs from the name we reached them by (Jenkins root URL, GitLab
// external_url). The path is the meaningful part. The host is not trusted.
func Rebase(origin *url.URL, raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("parse server URL: %w", err)
	}
	if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
		return "", ErrSchemeNotAllow
	}
	if hasDotSegment(u.Path) {
		// The caller falls back to a URL built from the checked repo path.
		return "", fmt.Errorf("server URL path: %w", ErrCrossOrigin)
	}
	out := *origin
	out.User = nil
	out.Path = u.Path
	out.RawPath = u.RawPath
	out.RawQuery = u.RawQuery
	out.Fragment = ""
	if out.Path == "" {
		out.Path = "/"
	}
	return out.String(), nil
}

func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// RepoKey is the selfhosted repo key `<host>[:port]/<path>` of CONVENTIONS.md.
func RepoKey(origin *url.URL, path string) string {
	return hostPort(origin) + "/" + strings.Trim(path, "/")
}

// LogURL is the form of a URL that may appear in the request log, an error or a
// report: no userinfo, no query, no fragment. Query strings can hold signed
// tokens and userinfo holds credentials.
func LogURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	c := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}
	return c.String()
}

// StrippedURL is a URL read from content with its userinfo removed.
type StrippedURL struct {
	URL string // safe to store and to request
	// HadSecret is set when the URL carried a password or an http(s) user part.
	// Tokens are often sent as the user part (https://<token>@host), so any
	// http(s) userinfo counts as a credential and becomes a masked lead.
	HadSecret bool
	Masked    string // scan.Redact form of the removed userinfo, never the value
}

// StripUserinfo removes userinfo from a URL harvested from content. ssh and
// scp-style remotes keep a plain user name such as `git`, which is not a
// secret, but lose any password.
func StripUserinfo(raw string) StrippedURL {
	raw = strings.TrimSpace(raw)
	if scpLike(raw) {
		return StrippedURL{URL: raw}
	}
	u, err := url.Parse(raw)
	if err != nil {
		// A URL that does not parse is never kept as is: part of a credential
		// may sit where the parser expected a port.
		clean, removed := stripAt(raw)
		out := StrippedURL{}
		if removed != "" {
			out.HadSecret, out.Masked = true, scan.Redact(removed)
		}
		if _, err := url.Parse(clean); err == nil {
			out.URL = clean
		}
		return out
	}
	if u.User == nil {
		return StrippedURL{URL: raw}
	}
	secret := u.User.String()
	pw, hasPW := u.User.Password()
	scheme := strings.ToLower(u.Scheme)
	if (scheme == "ssh" || scheme == "git+ssh") && !hasPW {
		return StrippedURL{URL: raw}
	}
	if hasPW && (scheme == "ssh" || scheme == "git+ssh") {
		u.User = url.User(u.User.Username())
		return StrippedURL{URL: reparsed(u), HadSecret: true, Masked: scan.Redact(pw)}
	}
	u.User = nil
	return StrippedURL{URL: reparsed(u), HadSecret: true, Masked: scan.Redact(secret)}
}

// reparsed is the string form of u when it parses back to the same host and
// userinfo. A URL with an empty host and a path starting with `//` reads back
// as another authority once the userinfo is gone, so such a URL is dropped
// rather than kept.
func reparsed(u *url.URL) string {
	s := u.String()
	back, err := url.Parse(s)
	if err != nil || back.Host != u.Host || userString(back.User) != userString(u.User) {
		return ""
	}
	return s
}

func userString(ui *url.Userinfo) string {
	if ui == nil {
		return "\x00none"
	}
	return ui.String()
}

// scpLike matches `user@host:path` remotes, which have no scheme.
func scpLike(s string) bool {
	if strings.Contains(s, "://") {
		return false
	}
	at := strings.Index(s, "@")
	colon := strings.Index(s, ":")
	return at > 0 && colon > at && !strings.ContainsAny(s[:at], "/:")
}

// stripAt drops anything up to the last @ before the path when a URL does not
// parse, so a malformed credential URL never survives in clear. It returns the
// cleaned URL and the removed part.
func stripAt(raw string) (clean, removed string) {
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw, ""
	}
	rest := raw[i+3:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	if at := strings.LastIndex(rest[:end], "@"); at >= 0 {
		return raw[:i+3] + rest[at+1:], rest[:at]
	}
	return raw, ""
}
