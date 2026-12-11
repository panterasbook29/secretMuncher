package weblink

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// escPath percent-encodes a slash-separated path segment by segment. It is
// the encoding today's GitHub links use (url.URL.EscapedPath), so their URLs
// do not change. ok is false for an empty path, an empty segment (which
// includes a leading or trailing slash) and a "." or ".." segment: browsers
// resolve dot segments even when they are percent-encoded, so such a path
// could leave the repo the link is meant for.
func escPath(p string) (string, bool) {
	if p == "" {
		return "", false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	return (&url.URL{Path: p}).EscapedPath(), true
}

// segments escapes a repo key or name made of one or more segments.
func segments(key string) (string, bool) { return escPath(key) }

// segment escapes one path segment (a handle, a package or version name).
func segment(s string) (string, bool) {
	if strings.Contains(s, "/") {
		return "", false
	}
	return escPath(s)
}

// reSafeBase is the character set of a base URL taken from API data: no
// quotes, brackets, spaces, '@' (userinfo), '?' or '#'. Square brackets are
// allowed for an IPv6 host and checked by url.Parse.
var reSafeBase = regexp.MustCompile(`^https://[A-Za-z0-9._~:/%+\[\]-]+$`)

// safeBase accepts an https URL from API data (html_url, web_url) as the base
// of other links: no userinfo, query or fragment, a valid host, valid escapes
// and no dot segments. The result has no trailing slash.
func safeBase(raw string) (string, bool) {
	if len(raw) > 2048 || !reSafeBase.MatchString(raw) {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	if _, ok := validHost(u.Host); !ok {
		return "", false
	}
	if p := strings.Trim(u.Path, "/"); p != "" {
		if _, ok := escPath(p); !ok {
			return "", false
		}
	}
	return strings.TrimRight(raw, "/"), true
}

// baseHost is the lower-case host[:port] of a URL accepted by safeBase.
func baseHost(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

var (
	reHostName = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?::[0-9]{1,5})?$`)
	reHostIPv6 = regexp.MustCompile(`^\[([0-9A-Fa-f:.]+)\](?::[0-9]{1,5})?$`)
)

// validHost checks a host[:port] (a DNS name, an IPv4 address or a bracketed
// IPv6 address) and returns it in lower case.
func validHost(h string) (string, bool) {
	if len(h) > 260 {
		return "", false
	}
	if m := reHostIPv6.FindStringSubmatch(h); m != nil {
		if a, err := netip.ParseAddr(m[1]); err != nil || !a.Is6() || a.Zone() != "" {
			return "", false
		}
	} else if !reHostName.MatchString(h) {
		return "", false
	}
	return strings.ToLower(h), true
}
