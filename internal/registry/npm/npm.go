// Package npm is a thin client for the public npm registry: packuments,
// version documents, a user's or scope's packages, and search. It does no
// entity or evidence work and downloads nothing.
package npm

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"path"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/registry"
)

// DefaultBase is the public registry.
const DefaultBase = "https://registry.npmjs.org"

// DefaultTarballHosts are the hosts tarball URLs may point at.
var DefaultTarballHosts = []string{"registry.npmjs.org"}

// Accept headers selecting the two packument formats.
const (
	acceptFull   = "application/json"
	acceptAbbrev = "application/vnd.npm.install-v1+json"
)

// Client talks to one npm registry.
type Client struct {
	G    registry.Getter
	Base string // DefaultBase when empty
	// TarballHosts overrides DefaultTarballHosts. The base host is always
	// allowed as well.
	TarballHosts []string
}

// New returns a client for the public registry.
func New(g registry.Getter) *Client { return &Client{G: g, Base: DefaultBase} }

func (c *Client) base() string {
	if c.Base == "" {
		return DefaultBase
	}
	return strings.TrimRight(c.Base, "/")
}

func (c *Client) get(ctx context.Context, rel, accept string, v any) error {
	u := c.base() + rel
	r, err := c.G.Get(ctx, u, map[string]string{"Accept": accept})
	if err := registry.DecodeJSON(r, err, v); err != nil {
		return fmt.Errorf("npm: %w", err)
	}
	return nil
}

// Packument fetches the full document, or the abbreviated one, which lacks
// people, times and the repository. A full document over the fetch size cap
// gives registry.ErrTooLarge. The caller then falls back to the abbreviated
// form and single version documents.
func (c *Client) Packument(ctx context.Context, name string, abbreviated bool) (*Packument, error) {
	p, err := PackagePath(name)
	if err != nil {
		return nil, err
	}
	accept := acceptFull
	if abbreviated {
		accept = acceptAbbrev
	}
	var doc Packument
	if err := c.get(ctx, p, accept, &doc); err != nil {
		return nil, err
	}
	if !isObjectDoc(&doc) {
		return nil, fmt.Errorf("npm: %w: packument of %s has no name", registry.ErrMalformed, name)
	}
	doc.Abbreviated = abbreviated
	return &doc, nil
}

func isObjectDoc(p *Packument) bool { return p.Name != "" || p.ID != "" || len(p.Versions) > 0 }

// Version fetches /<name>/<version>. version may also be a dist-tag.
func (c *Client) Version(ctx context.Context, name, version string) (*Version, error) {
	p, err := PackagePath(name)
	if err != nil {
		return nil, err
	}
	if err := ValidVersion(version); err != nil {
		return nil, err
	}
	var v Version
	if err := c.get(ctx, p+"/"+url.PathEscape(version), acceptFull, &v); err != nil {
		return nil, err
	}
	if v.Version == "" {
		return nil, fmt.Errorf("npm: %w: version document of %s has no version", registry.ErrMalformed, name)
	}
	return &v, nil
}

// UserPackages lists the packages a user can publish (/-/user/<u>/package).
// The answer is complete and unpaginated. Values are "read" or "write".
func (c *Client) UserPackages(ctx context.Context, user string) (map[string]string, error) {
	if err := ValidUser(user); err != nil {
		return nil, err
	}
	return c.accessList(ctx, "/-/user/"+url.PathEscape(user)+"/package")
}

// ScopePackages lists the public packages of a scope or org
// (/-/org/<scope>/package). scope may carry a leading "@". A 200 shows the
// scope exists. It does not show who owns it.
func (c *Client) ScopePackages(ctx context.Context, scope string) (map[string]string, error) {
	scope = strings.TrimPrefix(scope, "@")
	if err := ValidScope(scope); err != nil {
		return nil, err
	}
	return c.accessList(ctx, "/-/org/"+url.PathEscape(scope)+"/package")
}

func (c *Client) accessList(ctx context.Context, rel string) (map[string]string, error) {
	var raw map[string]registry.Text
	if err := c.get(ctx, rel, acceptFull, &raw); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		out[k] = string(v)
	}
	return out, nil
}

// Download returns the tarball of v as data after checking its URL against
// the client's host policy. A URL on another host, with userinfo, or not on
// https gives registry.ErrUnsafeURL. A malformed integrity gives
// registry.ErrMalformed, so a download is never made without the check the
// registry promised.
func (c *Client) Download(v *Version) (registry.Download, error) {
	pol := registry.URLPolicy{Hosts: c.TarballHosts, Base: c.base()}
	if pol.Hosts == nil {
		pol.Hosts = DefaultTarballHosts
	}
	if err := pol.CheckURL(v.Dist.Tarball); err != nil {
		return registry.Download{}, fmt.Errorf("npm: %s@%s: %w", v.Name, v.Version, err)
	}
	digest, err := SRIDigest(v.Dist.Integrity)
	if err != nil {
		return registry.Download{}, fmt.Errorf("npm: %s@%s: %w", v.Name, v.Version, err)
	}
	u, _ := url.Parse(v.Dist.Tarball)
	name := path.Base(u.Path)
	if err := registry.SafeFilename(name); err != nil {
		return registry.Download{}, fmt.Errorf("npm: %s@%s: %w", v.Name, v.Version, err)
	}
	return registry.Download{
		URL:      v.Dist.Tarball,
		Filename: name,
		Digest:   digest,
		Size:     v.Dist.UnpackedSize,
	}, nil
}

// SRIDigest picks the sha512 entry of an SRI integrity string, the form
// fetch.Client.Download verifies. It gives "" when there is nothing it can
// verify: an empty field, or only a sha1 entry (old versions, which also have
// only a sha1 shasum). A sha512 entry that does not decode, or text that is
// not SRI at all, is registry.ErrMalformed.
func SRIDigest(integrity string) (string, error) {
	weak := false
	for _, f := range strings.Fields(integrity) {
		alg, b64, ok := strings.Cut(f, "-")
		b64, _, _ = strings.Cut(b64, "?") // SRI allows options after "?"
		sum, err := base64.StdEncoding.DecodeString(b64)
		want, known := sriLen[alg]
		if !ok || !known || err != nil || len(sum) != want {
			return "", fmt.Errorf("%w: bad integrity entry", registry.ErrMalformed)
		}
		if alg == "sha512" {
			return "sha512-" + b64, nil
		}
		weak = true
	}
	if weak || strings.TrimSpace(integrity) == "" {
		return "", nil
	}
	return "", fmt.Errorf("%w: bad integrity", registry.ErrMalformed)
}

// sriLen is the digest length of each SRI algorithm npm has used.
var sriLen = map[string]int{"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}
