package npm

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/registry"
)

// Packument is a package document, full or abbreviated. The abbreviated form
// has only Name, Modified, DistTags and the install fields of each version:
// no people, no times, no repository.
type Packument struct {
	ID           registry.Text     `json:"_id"`
	Name         registry.Text     `json:"name"`
	Modified     registry.Text     `json:"modified"`
	DistTags     map[string]string `json:"-"`
	Maintainers  People            `json:"maintainers"`
	Author       *Person           `json:"author"`
	Contributors People            `json:"contributors"`
	Repository   Repository        `json:"repository"`
	Homepage     registry.Text     `json:"homepage"`
	Bugs         Bugs              `json:"bugs"`
	Time         Times             `json:"time"`
	Readme       registry.Text     `json:"readme"`
	// Versions holds every version that decoded. A version document of the
	// wrong shape is counted in BadVersions instead, so the gap is visible.
	Versions    map[string]*Version `json:"-"`
	BadVersions int                 `json:"-"`
	// Abbreviated is set by the client when it asked for the corgi form.
	Abbreviated bool `json:"-"`
}

// UnmarshalJSON decodes leniently: one odd version or dist-tag does not
// lose the whole package.
func (p *Packument) UnmarshalJSON(b []byte) error {
	type plain Packument
	var aux struct {
		*plain
		DistTags map[string]json.RawMessage `json:"dist-tags"`
		Versions map[string]json.RawMessage `json:"versions"`
	}
	aux.plain = (*plain)(p)
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	p.DistTags = map[string]string{}
	for k, v := range aux.DistTags {
		var s string
		if json.Unmarshal(v, &s) == nil && s != "" {
			p.DistTags[k] = s
		}
	}
	p.Versions = make(map[string]*Version, len(aux.Versions))
	for k, raw := range aux.Versions {
		var v Version
		if k == "" || json.Unmarshal(raw, &v) != nil || !isObject(raw) {
			p.BadVersions++
			continue
		}
		if v.Version == "" {
			v.Version = registry.Text(k)
		}
		p.Versions[k] = &v
	}
	return nil
}

// VersionKeys returns the version keys in ascending version order.
func (p *Packument) VersionKeys() []string {
	keys := make([]string, 0, len(p.Versions))
	for k := range p.Versions {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if c := registry.CompareVersions(keys[i], keys[j]); c != 0 {
			return c < 0
		}
		return keys[i] < keys[j]
	})
	return keys
}

// Releases lists the versions for registry.Select. Times come from the full
// packument. Unpublished packages and versions without a tarball are skipped.
func (p *Packument) Releases() []registry.Release {
	var out []registry.Release
	for _, k := range p.VersionKeys() {
		v := p.Versions[k]
		out = append(out, registry.Release{
			Version: k,
			Time:    p.Time.Versions[k],
			Skip:    p.Time.Unpublished != nil || v.Dist.Tarball == "",
		})
	}
	return out
}

// Version is one version document, from the packument or from /<name>/<v>.
type Version struct {
	Name          registry.Text `json:"name"`
	Version       registry.Text `json:"version"`
	Maintainers   People        `json:"maintainers"`
	Author        *Person       `json:"author"`
	Contributors  People        `json:"contributors"`
	NPMUser       *Publisher    `json:"_npmUser"`
	Dist          Dist          `json:"dist"`
	Deprecated    Deprecated    `json:"deprecated"`
	Repository    Repository    `json:"repository"`
	Homepage      registry.Text `json:"homepage"`
	GitHead       registry.Text `json:"gitHead"`
	PublishConfig PublishConfig `json:"publishConfig"`
}

// Publisher is _npmUser: the account that published a version. Under npm
// trusted publishing (OIDC) Name is "GitHub Actions" and Approver is the human.
type Publisher struct {
	Name             registry.Text     `json:"name"`
	Email            registry.Text     `json:"email"`
	Approver         *Person           `json:"approver"`
	TrustedPublisher *TrustedPublisher `json:"trustedPublisher"`
}

// UnmarshalJSON accepts an object or the "name <email>" string form.
func (u *Publisher) UnmarshalJSON(b []byte) error {
	if s, ok := jsonString(b); ok {
		pp := ParsePerson(s)
		*u = Publisher{Name: registry.Text(pp.Name), Email: registry.Text(pp.Email)}
		return nil
	}
	type plain Publisher
	var p plain
	if !isObject(b) || json.Unmarshal(b, &p) != nil {
		*u = Publisher{}
		return nil
	}
	*u = Publisher(p)
	return nil
}

// TrustedPublisher names the CI identity provider of an OIDC publish.
type TrustedPublisher struct {
	ID           registry.Text `json:"id"`
	OIDCConfigID registry.Text `json:"oidcConfigId"`
}

// UnmarshalJSON ignores a field of the wrong shape.
func (t *TrustedPublisher) UnmarshalJSON(b []byte) error {
	type plain TrustedPublisher
	var p plain
	if isObject(b) && json.Unmarshal(b, &p) == nil {
		*t = TrustedPublisher(p)
	}
	return nil
}

// Dist is where a version's tarball lives and how to verify it.
type Dist struct {
	Tarball      string `json:"-"`
	Integrity    string `json:"-"`
	Shasum       string `json:"-"`
	UnpackedSize int64  `json:"-"`
	FileCount    int64  `json:"-"`
}

// UnmarshalJSON reads the dist fields leniently.
func (d *Dist) UnmarshalJSON(b []byte) error {
	var aux struct {
		Tarball      registry.Text `json:"tarball"`
		Integrity    registry.Text `json:"integrity"`
		Shasum       registry.Text `json:"shasum"`
		UnpackedSize json.Number   `json:"unpackedSize"`
		FileCount    json.Number   `json:"fileCount"`
	}
	*d = Dist{}
	if !isObject(b) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if dec.Decode(&aux) != nil {
		var loose struct {
			Tarball   registry.Text `json:"tarball"`
			Integrity registry.Text `json:"integrity"`
			Shasum    registry.Text `json:"shasum"`
		}
		_ = json.Unmarshal(b, &loose)
		aux.Tarball, aux.Integrity, aux.Shasum = loose.Tarball, loose.Integrity, loose.Shasum
	}
	d.Tarball, d.Integrity, d.Shasum = string(aux.Tarball), string(aux.Integrity), string(aux.Shasum)
	d.UnpackedSize, _ = aux.UnpackedSize.Int64()
	d.FileCount, _ = aux.FileCount.Int64()
	return nil
}

// PublishConfig keeps only the registry a version was published to.
type PublishConfig struct {
	Registry registry.Text `json:"registry"`
}

// UnmarshalJSON ignores a field of the wrong shape.
func (c *PublishConfig) UnmarshalJSON(b []byte) error {
	type plain PublishConfig
	var p plain
	if isObject(b) && json.Unmarshal(b, &p) == nil {
		*c = PublishConfig(p)
	}
	return nil
}

// Deprecated is the deprecated field: a message string, absent, null, "" (npm
// writes "" to un-deprecate), or a bool in some old documents.
type Deprecated struct {
	Is      bool
	Message string
}

// UnmarshalJSON implements json.Unmarshaler.
func (d *Deprecated) UnmarshalJSON(b []byte) error {
	*d = Deprecated{}
	if s, ok := jsonString(b); ok {
		d.Is, d.Message = s != "", s
		return nil
	}
	var v bool
	if json.Unmarshal(b, &v) == nil {
		d.Is = v
	}
	return nil
}

// Repository is the repository field: an object {type, url, directory}, a
// bare string ("github:o/r", "o/r" or a URL), or in old documents an array.
type Repository struct {
	Type      string
	URL       string
	Directory string
}

// UnmarshalJSON implements json.Unmarshaler.
func (r *Repository) UnmarshalJSON(b []byte) error {
	*r = Repository{}
	if s, ok := jsonString(b); ok {
		r.URL = s
		return nil
	}
	var arr []json.RawMessage
	if json.Unmarshal(b, &arr) == nil {
		// Only one level: recursing into nested arrays re-parses the rest at
		// every level, which a hostile document makes quadratic.
		if len(arr) > 0 && !isArray(arr[0]) {
			return r.UnmarshalJSON(arr[0])
		}
		return nil
	}
	var o struct {
		Type      registry.Text `json:"type"`
		URL       registry.Text `json:"url"`
		Directory registry.Text `json:"directory"`
	}
	if isObject(b) && json.Unmarshal(b, &o) == nil {
		*r = Repository{Type: string(o.Type), URL: string(o.URL), Directory: string(o.Directory)}
	}
	return nil
}

// Ref resolves the repository to a forge platform and key when it can.
func (r Repository) Ref() (registry.RepoRef, bool) {
	return registry.ParseRepo(r.URL)
}

// Bugs is the bugs field: {url, email} or a bare URL string.
type Bugs struct {
	URL   string
	Email string
}

// UnmarshalJSON implements json.Unmarshaler.
func (g *Bugs) UnmarshalJSON(b []byte) error {
	*g = Bugs{}
	if s, ok := jsonString(b); ok {
		g.URL = s
		return nil
	}
	var o struct {
		URL   registry.Text `json:"url"`
		Email registry.Text `json:"email"`
	}
	if isObject(b) && json.Unmarshal(b, &o) == nil {
		*g = Bugs{URL: string(o.URL), Email: string(o.Email)}
	}
	return nil
}

// Times is the time object of a full packument.
type Times struct {
	Created  time.Time
	Modified time.Time
	// Versions maps a version to its publish time. It keeps entries of
	// versions that were later unpublished, so selection works from Versions
	// of the packument, not from this map.
	Versions map[string]time.Time
	// Unpublished is set when the whole package was unpublished.
	Unpublished *Unpublished
}

// Unpublished is time.unpublished. Its shape is UNVERIFIED (packages spec
// 1.2), so any value at all marks the package unpublished, and the known
// fields are read when present.
type Unpublished struct {
	Time     time.Time
	Versions []string
}

// UnmarshalJSON implements json.Unmarshaler.
func (t *Times) UnmarshalJSON(b []byte) error {
	*t = Times{Versions: map[string]time.Time{}}
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	for k, raw := range m {
		switch k {
		case "unpublished":
			// null is the field's absence, not an unknown shape.
			if string(bytes.TrimSpace(raw)) != "null" {
				t.Unpublished = parseUnpublished(raw)
			}
		case "created":
			t.Created = parseTime(raw)
		case "modified":
			t.Modified = parseTime(raw)
		default:
			if ts := parseTime(raw); !ts.IsZero() {
				t.Versions[k] = ts
			}
		}
	}
	return nil
}

func parseUnpublished(raw json.RawMessage) *Unpublished {
	u := &Unpublished{}
	if s, ok := jsonString(raw); ok {
		u.Time = parseTimeString(s)
		return u
	}
	var o struct {
		Time     json.RawMessage `json:"time"`
		Versions []string        `json:"versions"`
	}
	if json.Unmarshal(raw, &o) == nil {
		u.Time = parseTime(o.Time)
		u.Versions = o.Versions
	}
	return u
}

func parseTime(raw json.RawMessage) time.Time {
	s, ok := jsonString(raw)
	if !ok {
		return time.Time{}
	}
	return parseTimeString(s)
}

func parseTimeString(s string) time.Time {
	ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	if err != nil {
		return time.Time{}
	}
	return ts.UTC()
}

func jsonString(b []byte) (string, bool) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(b, &s) != nil {
		return "", false
	}
	return s, true
}

func isObject(b []byte) bool {
	b = bytes.TrimSpace(b)
	return len(b) > 0 && b[0] == '{'
}

func isArray(b []byte) bool {
	b = bytes.TrimSpace(b)
	return len(b) > 0 && b[0] == '['
}
