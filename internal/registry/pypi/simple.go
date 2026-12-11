package pypi

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/panterasbook29/secretMuncher/internal/registry"
)

// acceptSimple selects the PEP 691 JSON form. Without it the answer is HTML.
const acceptSimple = "application/vnd.pypi.simple.v1+json"

// SimpleProject is the Simple JSON API answer for one project. It has files
// and versions, and no author or ownership data.
type SimpleProject struct {
	Name     string
	Status   string // project-status.status, "" when absent
	Versions []string
	Files    []File
}

// Simple fetches /simple/<normalized>/. The name is normalized first, which
// saves the registry's redirect.
func (c *Client) Simple(ctx context.Context, name string) (*SimpleProject, error) {
	if err := ValidName(name); err != nil {
		return nil, err
	}
	r, err := c.G.Get(ctx, c.base()+"/simple/"+Normalize(name)+"/", map[string]string{"Accept": acceptSimple})
	if err := checkPage(r, err); err != nil {
		return nil, err
	}
	s, err := DecodeSimple(r.Body)
	if err != nil {
		return nil, fmt.Errorf("pypi: %s: %w", r.URL, err)
	}
	return s, nil
}

// DecodeSimple decodes a Simple JSON answer. A document without a name is
// registry.ErrMalformed.
func DecodeSimple(b []byte) (*SimpleProject, error) {
	var raw struct {
		Name   registry.Text `json:"name"`
		Status struct {
			Status registry.Text `json:"status"`
		} `json:"project-status"`
		Versions []registry.Text `json:"versions"`
		Files    json.RawMessage `json:"files"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("%w: %v", registry.ErrMalformed, err)
	}
	if raw.Name == "" {
		return nil, fmt.Errorf("%w: no name", registry.ErrMalformed)
	}
	s := &SimpleProject{Name: string(raw.Name), Status: string(raw.Status.Status)}
	for _, v := range raw.Versions {
		if v != "" {
			s.Versions = append(s.Versions, string(v))
		}
	}
	s.Files = decodeFiles(rawList(raw.Files), decodeSimpleFile)
	return s, nil
}

func decodeSimpleFile(b []byte) (File, bool) {
	var f struct {
		Filename       registry.Text            `json:"filename"`
		URL            registry.Text            `json:"url"`
		Hashes         map[string]registry.Text `json:"hashes"`
		Size           json.Number              `json:"size"`
		UploadTime     registry.Text            `json:"upload-time"`
		Yanked         json.RawMessage          `json:"yanked"`
		RequiresPython registry.Text            `json:"requires-python"`
	}
	if json.Unmarshal(b, &f) != nil || f.Filename == "" || f.URL == "" {
		return File{}, false
	}
	out := File{
		Filename: string(f.Filename), URL: string(f.URL), SHA256: string(f.Hashes["sha256"]),
		RequiresPython: string(f.RequiresPython),
	}
	out.Size, _ = f.Size.Int64()
	out.UploadTime = uploadTime(string(f.UploadTime), "")
	y, ok := yanked(f.Yanked)
	out.Yanked = y || !ok
	if y && ok {
		var reason string
		if json.Unmarshal(f.Yanked, &reason) == nil {
			out.YankedReason = reason
		}
	}
	return out, true
}

// ReleaseList groups the files by the version in their filenames, for
// registry.Select. A listed version with no files, or only yanked ones, is
// skipped. Files whose version cannot be read are left out and counted.
func (s *SimpleProject) ReleaseList() (rs []registry.Release, unmatched int) {
	byVersion := map[string][]File{}
	for _, v := range s.Versions {
		byVersion[v] = nil
	}
	for _, f := range s.Files {
		v := FileVersion(s.Name, f.Filename)
		if v == "" {
			unmatched++
			continue
		}
		byVersion[v] = append(byVersion[v], f)
	}
	for v, fs := range byVersion {
		rs = append(rs, releaseOf(v, fs))
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].Version < rs[j].Version })
	return rs, unmatched
}

// FilesOf returns the files of one version.
func (s *SimpleProject) FilesOf(version string) []File {
	var out []File
	for _, f := range s.Files {
		if FileVersion(s.Name, f.Filename) == version {
			out = append(out, f)
		}
	}
	return out
}
