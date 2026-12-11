// Package pypi is a thin client for PyPI: the JSON API for a project and a
// release, the Simple JSON API, and the XML-RPC user_packages and
// package_roles calls. It does no entity or evidence work and downloads
// nothing.
package pypi

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/registry"
)

// DefaultBase serves the JSON, Simple and XML-RPC APIs.
const DefaultBase = "https://pypi.org"

// DefaultFileHosts are the hosts distribution URLs may point at.
var DefaultFileHosts = []string{"files.pythonhosted.org"}

// Client talks to one PyPI instance.
type Client struct {
	G registry.Getter
	// P carries the XML-RPC calls. Nil turns them off: XML-RPC is "planned
	// for deprecation" and is used best effort only.
	P    registry.Poster
	Base string // DefaultBase when empty
	// FileHosts overrides DefaultFileHosts. The base host is always allowed.
	FileHosts []string

	mu        sync.Mutex
	notBefore time.Time
	sleep     func(context.Context, time.Duration) error
}

// New returns a client for pypi.org. p may be nil.
func New(g registry.Getter, p registry.Poster) *Client {
	return &Client{G: g, P: p, Base: DefaultBase}
}

func (c *Client) base() string {
	if c.Base == "" {
		return DefaultBase
	}
	return strings.TrimRight(c.Base, "/")
}

// Project is a JSON API document: /pypi/<name>/json or the release form.
type Project struct {
	Info       Info
	LastSerial int64
	// Ownership is nil when the answer had no ownership field.
	Ownership *Ownership
	// Releases maps version to files (project endpoint only, deprecated by
	// PyPI but still served). A version with no files has an empty list.
	Releases map[string][]File
	// URLs are the files of this release, or of the latest one.
	URLs []File
}

// Info is the info object.
type Info struct {
	Name, Version               string
	Author, AuthorEmail         string
	Maintainer, MaintainerEmail string
	HomePage, DownloadURL       string
	Summary, Description        string
	ProjectURLs                 map[string]string
	Yanked                      bool
	YankedReason                string
}

// Ownership names the PyPI accounts behind a project: the anonymous link from
// a package to usernames.
type Ownership struct {
	Organization string
	Roles        []Role
}

// Role is one role holder: Role is "Owner" or "Maintainer". In user_packages
// answers User is empty and Project names the project.
type Role struct {
	Role    string
	User    string
	Project string
}

// File is one distribution file from any of the APIs.
type File struct {
	Filename       string
	URL            string
	PackageType    string // sdist, bdist_wheel, ...; "" from the Simple API
	PythonVersion  string
	Size           int64
	SHA256         string
	UploadTime     time.Time
	Yanked         bool
	YankedReason   string
	RequiresPython string
}

// Addresses returns the addresses in author_email and maintainer_email. These
// are self-declared, free text and tied to no PyPI account. When a field holds
// one address with no display name, the matching author or maintainer field
// gives the name.
func (i Info) Addresses() []Address {
	var out []Address
	for _, f := range []struct{ field, text, name string }{
		{"author_email", i.AuthorEmail, i.Author},
		{"maintainer_email", i.MaintainerEmail, i.Maintainer},
	} {
		as := ExtractAddresses(f.text)
		for k := range as {
			as[k].Field = f.field
		}
		if len(as) == 1 && as[0].Name == "" && !strings.Contains(f.name, ",") {
			as[0].Name = strings.Join(strings.Fields(f.name), " ")
		}
		out = append(out, as...)
	}
	return out
}

// RepoRefs resolves project_urls and home_page to forge repositories, in
// label order, without repeats.
func (i Info) RepoRefs() []registry.RepoRef {
	labels := make([]string, 0, len(i.ProjectURLs))
	for k := range i.ProjectURLs {
		labels = append(labels, k)
	}
	sort.Strings(labels)
	var out []registry.RepoRef
	seen := map[string]bool{}
	for _, u := range append(valuesOf(i.ProjectURLs, labels), i.HomePage) {
		ref, ok := registry.ParseRepo(u)
		if !ok || seen[ref.Platform+"/"+ref.Key] {
			continue
		}
		seen[ref.Platform+"/"+ref.Key] = true
		out = append(out, ref)
	}
	return out
}

func valuesOf(m map[string]string, keys []string) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

// ReleaseList lists the releases for registry.Select. A release whose files are
// all yanked, or that has no files, is skipped. Its time is its earliest
// upload.
func (p *Project) ReleaseList() []registry.Release {
	out := make([]registry.Release, 0, len(p.Releases))
	for v, files := range p.Releases {
		out = append(out, releaseOf(v, files))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out
}

func releaseOf(v string, files []File) registry.Release {
	r := registry.Release{Version: v, Skip: true}
	for _, f := range files {
		if !f.UploadTime.IsZero() && (r.Time.IsZero() || f.UploadTime.Before(r.Time)) {
			r.Time = f.UploadTime
		}
		if !f.Yanked {
			r.Skip = false
		}
	}
	return r
}

// Project fetches /pypi/<name>/json. Lookup does not need the normalized
// name. Info.Name is the canonical display name.
func (c *Client) Project(ctx context.Context, name string) (*Project, error) {
	if err := ValidName(name); err != nil {
		return nil, err
	}
	return c.jsonDoc(ctx, "/pypi/"+url.PathEscape(name)+"/json")
}

// Release fetches /pypi/<name>/<version>/json. Info.Yanked says whether that
// release is yanked.
func (c *Client) Release(ctx context.Context, name, version string) (*Project, error) {
	if err := ValidName(name); err != nil {
		return nil, err
	}
	if err := ValidVersion(version); err != nil {
		return nil, err
	}
	return c.jsonDoc(ctx, "/pypi/"+url.PathEscape(name)+"/"+url.PathEscape(version)+"/json")
}

func (c *Client) jsonDoc(ctx context.Context, rel string) (*Project, error) {
	r, err := c.G.Get(ctx, c.base()+rel, map[string]string{"Accept": "application/json"})
	if err := checkPage(r, err); err != nil {
		return nil, err
	}
	p, err := DecodeProject(r.Body)
	if err != nil {
		return nil, fmt.Errorf("pypi: %s: %w", r.URL, err)
	}
	return p, nil
}

// checkPage classifies an answer and spots the bot challenge page.
func checkPage(r *fetch.Response, err error) error {
	if err := registry.Check(r, err); err != nil {
		return fmt.Errorf("pypi: %w", err)
	}
	if registry.IsHTML(r) {
		if IsClientChallenge(r.Body) {
			return fmt.Errorf("pypi: %w: %s", ErrChallenge, r.URL)
		}
		return fmt.Errorf("pypi: %w: HTML instead of JSON from %s", registry.ErrMalformed, r.URL)
	}
	return nil
}

// ErrChallenge is the Fastly "Client Challenge" page. It is bot protection:
// record a gap, never try to get past it.
var ErrChallenge = fmt.Errorf("%w: client challenge page", registry.ErrMalformed)

// IsClientChallenge reports whether an HTML body is the challenge page.
func IsClientChallenge(body []byte) bool {
	head := body
	if len(head) > 8192 {
		head = head[:8192]
	}
	return bytes.Contains(bytes.ToLower(head), []byte("<title>client challenge</title>"))
}

type rawProject struct {
	Info       *rawInfo                   `json:"info"`
	LastSerial registry.Text              `json:"last_serial"`
	Ownership  json.RawMessage            `json:"ownership"`
	Releases   map[string]json.RawMessage `json:"releases"`
	URLs       json.RawMessage            `json:"urls"`
}

type rawInfo struct {
	Name            registry.Text   `json:"name"`
	Version         registry.Text   `json:"version"`
	Author          registry.Text   `json:"author"`
	AuthorEmail     registry.Text   `json:"author_email"`
	Maintainer      registry.Text   `json:"maintainer"`
	MaintainerEmail registry.Text   `json:"maintainer_email"`
	HomePage        registry.Text   `json:"home_page"`
	DownloadURL     registry.Text   `json:"download_url"`
	Summary         registry.Text   `json:"summary"`
	Description     registry.Text   `json:"description"`
	ProjectURLs     json.RawMessage `json:"project_urls"`
	Yanked          json.RawMessage `json:"yanked"`
	YankedReason    registry.Text   `json:"yanked_reason"`
}

// DecodeProject decodes a JSON API document. A document without info.name
// is registry.ErrMalformed. A file entry of the wrong shape is dropped and
// a release whose files cannot all be read is marked yanked, so selection
// skips it rather than scanning half of it.
func DecodeProject(b []byte) (*Project, error) {
	var raw rawProject
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("%w: %v", registry.ErrMalformed, err)
	}
	if raw.Info == nil || raw.Info.Name == "" {
		return nil, fmt.Errorf("%w: no info.name", registry.ErrMalformed)
	}
	in := raw.Info
	p := &Project{Info: Info{
		Name: string(in.Name), Version: string(in.Version),
		Author: string(in.Author), AuthorEmail: string(in.AuthorEmail),
		Maintainer: string(in.Maintainer), MaintainerEmail: string(in.MaintainerEmail),
		HomePage: string(in.HomePage), DownloadURL: string(in.DownloadURL),
		Summary: string(in.Summary), Description: string(in.Description),
		YankedReason: string(in.YankedReason),
	}}
	p.Info.Yanked, _ = yanked(in.Yanked)
	p.Info.ProjectURLs = decodeURLs(in.ProjectURLs)
	p.LastSerial, _ = strconv.ParseInt(string(raw.LastSerial), 10, 64)
	p.Ownership = decodeOwnership(raw.Ownership)
	if raw.Releases != nil {
		p.Releases = make(map[string][]File, len(raw.Releases))
		for v, fs := range raw.Releases {
			// A file list of the wrong shape leaves the release with no
			// files, so selection skips it.
			p.Releases[v] = decodeFiles(rawList(fs), decodeJSONFile)
		}
	}
	p.URLs = decodeFiles(rawList(raw.URLs), decodeJSONFile)
	return p, nil
}

func rawList(b json.RawMessage) []json.RawMessage {
	var out []json.RawMessage
	_ = json.Unmarshal(b, &out)
	return out
}

func decodeURLs(b json.RawMessage) map[string]string {
	var m map[string]registry.Text
	if json.Unmarshal(b, &m) != nil || len(m) == 0 {
		return nil
	}
	out := map[string]string{}
	for k, v := range m {
		if v != "" {
			out[k] = string(v)
		}
	}
	return out
}

func decodeOwnership(b json.RawMessage) *Ownership {
	var o struct {
		Organization registry.Text `json:"organization"`
		Roles        []struct {
			Role registry.Text `json:"role"`
			User registry.Text `json:"user"`
		} `json:"roles"`
	}
	if len(b) == 0 || string(b) == "null" || json.Unmarshal(b, &o) != nil {
		return nil
	}
	out := &Ownership{Organization: string(o.Organization)}
	for _, r := range o.Roles {
		if r.User != "" {
			out.Roles = append(out.Roles, Role{Role: string(r.Role), User: string(r.User)})
		}
	}
	return out
}

// decodeFiles keeps the files that decode. When one does not, the others are
// marked yanked so the release is skipped as a whole.
func decodeFiles(raws []json.RawMessage, dec func([]byte) (File, bool)) []File {
	out := make([]File, 0, len(raws))
	bad := false
	for _, r := range raws {
		f, ok := dec(r)
		if !ok {
			bad = true
			continue
		}
		out = append(out, f)
	}
	if bad {
		for i := range out {
			out[i].Yanked = true
			if out[i].YankedReason == "" {
				out[i].YankedReason = "a sibling file entry did not decode"
			}
		}
	}
	return out
}

func decodeJSONFile(b []byte) (File, bool) {
	var f struct {
		Filename       registry.Text            `json:"filename"`
		URL            registry.Text            `json:"url"`
		PackageType    registry.Text            `json:"packagetype"`
		PythonVersion  registry.Text            `json:"python_version"`
		Size           json.Number              `json:"size"`
		Digests        map[string]registry.Text `json:"digests"`
		UploadTime     registry.Text            `json:"upload_time_iso_8601"`
		UploadTimeOld  registry.Text            `json:"upload_time"`
		Yanked         json.RawMessage          `json:"yanked"`
		YankedReason   registry.Text            `json:"yanked_reason"`
		RequiresPython registry.Text            `json:"requires_python"`
	}
	if json.Unmarshal(b, &f) != nil || f.Filename == "" || f.URL == "" {
		return File{}, false
	}
	out := File{
		Filename: string(f.Filename), URL: string(f.URL), PackageType: string(f.PackageType),
		PythonVersion: string(f.PythonVersion), SHA256: string(f.Digests["sha256"]),
		YankedReason: string(f.YankedReason), RequiresPython: string(f.RequiresPython),
	}
	out.Size, _ = f.Size.Int64()
	out.UploadTime = uploadTime(string(f.UploadTime), string(f.UploadTimeOld))
	y, ok := yanked(f.Yanked)
	out.Yanked = y || !ok
	return out, true
}

// uploadTime prefers the RFC 3339 field. The old one has no zone and is UTC.
func uploadTime(iso, old string) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, iso); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse("2006-01-02T15:04:05", old); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

// yanked reads PEP 592 yanked: false, true, or a reason string (yanked, even
// when the string is empty). ok is false for any other shape, and the caller
// then treats the file as yanked.
func yanked(b json.RawMessage) (bool, bool) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return false, true
	}
	var v bool
	if json.Unmarshal(b, &v) == nil {
		return v, true
	}
	var s string
	if json.Unmarshal(b, &s) == nil {
		return true, true
	}
	return true, false
}

// Download returns a file as data after checking its URL and digest. A URL on
// another host, with userinfo, or not on https gives registry.ErrUnsafeURL. A
// sha256 that is not 64 hex digits gives registry.ErrMalformed.
func (c *Client) Download(f File) (registry.Download, error) {
	pol := registry.URLPolicy{Hosts: c.FileHosts, Base: c.base()}
	if pol.Hosts == nil {
		pol.Hosts = DefaultFileHosts
	}
	if err := pol.CheckURL(f.URL); err != nil {
		return registry.Download{}, fmt.Errorf("pypi: %q: %w", clipName(f.Filename), err)
	}
	if err := registry.SafeFilename(f.Filename); err != nil {
		return registry.Download{}, fmt.Errorf("pypi: %q: %w", clipName(f.Filename), err)
	}
	d := registry.Download{URL: f.URL, Filename: f.Filename, Size: f.Size}
	if f.SHA256 != "" {
		sum, err := hex.DecodeString(f.SHA256)
		if err != nil || len(sum) != 32 {
			return registry.Download{}, fmt.Errorf("pypi: %q: %w: bad sha256", clipName(f.Filename), registry.ErrMalformed)
		}
		d.Digest = "sha256:" + strings.ToLower(f.SHA256)
	}
	return d, nil
}

func clipName(s string) string {
	if len(s) > 100 {
		return s[:100] + "..."
	}
	return s
}
