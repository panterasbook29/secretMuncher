package registry

import (
	"fmt"
	"net/url"
	"strings"
)

// Download describes one artifact file. This package never fetches it. The
// caller passes URL and Digest to fetch.Client.Download.
type Download struct {
	URL      string
	Filename string
	// Digest is in the form fetch.Client.Download verifies: "sha512-<base64>"
	// for npm, "sha256:<hex>" for PyPI. Empty when the registry gave none.
	Digest string
	// Size is the size the registry declares, 0 when unknown. For npm it is
	// the unpacked size, an upper bound for the caller's cap check only.
	Size int64
}

// SafeFilename returns nil when name can serve as one plain file name. The
// name comes from registry metadata, so a caller that names a file, a
// directory or a finding location after it must not be led out of its
// directory by "..", a separator or a control byte.
func SafeFilename(name string) error {
	if name == "" || name == "." || name == ".." || len(name) > 255 {
		return fmt.Errorf("%w: unusable file name", ErrUnsafeURL)
	}
	for _, r := range name {
		if r == '/' || r == '\\' || r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: unusable file name", ErrUnsafeURL)
		}
	}
	return nil
}

// URLPolicy says which artifact URLs a client hands out.
type URLPolicy struct {
	// Hosts are the allowed artifact hosts (host or host:port, lower case).
	Hosts []string
	// Base is the registry base URL. Its own host is always allowed, and so is
	// its scheme on that host, so a test registry on plain http works.
	Base string
}

// CheckURL returns nil when raw is safe to download under p. A rejection
// wraps ErrUnsafeURL and never echoes the URL, which may carry a credential
// in its userinfo or query.
func (p URLPolicy) CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || raw == "" {
		return fmt.Errorf("%w: unparsable", ErrUnsafeURL)
	}
	if u.User != nil {
		return fmt.Errorf("%w: userinfo in URL", ErrUnsafeURL)
	}
	if u.Opaque != "" || u.Host == "" {
		return fmt.Errorf("%w: no host", ErrUnsafeURL)
	}
	host := strings.ToLower(u.Host)
	scheme := strings.ToLower(u.Scheme)
	if b, err := url.Parse(p.Base); err == nil && b.Host != "" && strings.EqualFold(b.Host, host) {
		if scheme == "https" || strings.EqualFold(b.Scheme, scheme) {
			return nil
		}
		return fmt.Errorf("%w: scheme %q", ErrUnsafeURL, clip(scheme, 16))
	}
	if scheme != "https" {
		return fmt.Errorf("%w: scheme %q", ErrUnsafeURL, clip(scheme, 16))
	}
	for _, h := range p.Hosts {
		if host == strings.ToLower(h) {
			return nil
		}
	}
	return fmt.Errorf("%w: host %q is not an artifact host", ErrUnsafeURL, clip(u.Hostname(), 100))
}
