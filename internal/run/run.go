// Package run manages a run directory: run.json (seeds), run.db, raw/.
package run

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/names"
)

// Config is the operator input for a run.
type Config struct {
	Company string   `json:"company"`
	Domains []string `json:"domains"`
	Orgs    []string `json:"orgs,omitempty"` // operator-known code orgs, e.g. github:acme
	Created string   `json:"created"`
	// Profile tunes triage for the target, e.g. "training" for companies that
	// publish lab, course and CTF material (see report.ProfileTraining).
	Profile string `json:"profile,omitempty"`
	// Active is the rules-of-engagement switch for requests to the assessed
	// company's own hosts (other than the homepage crawl). Off by default.
	Active bool `json:"active,omitempty"`
	// Sources turns collector sources on or off. A source missing from the map
	// keeps its default (on).
	Sources map[string]bool `json:"sources,omitempty"`
	// RoE is the absolute path of an optional roe.json (see LoadRoE).
	RoE string `json:"roe,omitempty"`
}

// SourceEnabled reports whether the operator left a source on. Sources are on
// unless --disable named them.
func (c Config) SourceEnabled(name string) bool {
	if on, ok := c.Sources[name]; ok {
		return on
	}
	return true
}

// SetSources applies --enable and --disable to the config. Every name must be
// in known (the sources collectors declare), so a typo cannot silently leave a
// source on. It reports whether the config changed.
func (c *Config) SetSources(enable, disable, known []string) (bool, error) {
	ok := map[string]bool{}
	for _, k := range known {
		ok[k] = true
	}
	want := map[string]bool{}
	for _, list := range []struct {
		flag  string
		names []string
		on    bool
	}{{"--enable", enable, true}, {"--disable", disable, false}} {
		for _, n := range list.names {
			n = strings.TrimSpace(n)
			if !ok[n] {
				return false, fmt.Errorf("%s %q: unknown source, want one of: %s", list.flag, n, knownList(known))
			}
			if prev, seen := want[n]; seen && prev != list.on {
				return false, fmt.Errorf("source %q is in both --enable and --disable", n)
			}
			want[n] = list.on
		}
	}
	changed := false
	for n, on := range want {
		if cur, set := c.Sources[n]; set && cur == on {
			continue
		}
		if c.Sources == nil {
			c.Sources = map[string]bool{}
		}
		c.Sources[n] = on
		changed = true
	}
	return changed, nil
}

func knownList(known []string) string {
	if len(known) == 0 {
		return "(no collector declares a source yet)"
	}
	seen := map[string]bool{}
	var s []string
	for _, k := range known {
		if !seen[k] {
			seen[k] = true
			s = append(s, k)
		}
	}
	sort.Strings(s)
	return strings.Join(s, ", ")
}

// Dir is an opened run directory.
type Dir struct {
	Path   string
	Config Config
}

// DB is the path of the run database.
func (d Dir) DB() string { return filepath.Join(d.Path, "run.db") }

// Raw is the directory holding archived raw responses.
func (d Dir) Raw() string { return filepath.Join(d.Path, "raw") }

// SeedDomains returns the registrable seed domains.
func (c Config) SeedDomains() []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range c.Domains {
		r := names.Registrable(d)
		if r != "" && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// IsSeedDomain reports whether host belongs to a seed domain.
func (c Config) IsSeedDomain(host string) bool {
	r := names.Registrable(host)
	for _, d := range c.SeedDomains() {
		if r == d {
			return true
		}
	}
	return false
}

// Profiles accepted by --profile ("" is the default).
var Profiles = []string{"training"}

// CheckProfile rejects unknown profiles.
func CheckProfile(p string) error {
	if p == "" {
		return nil
	}
	for _, k := range Profiles {
		if p == k {
			return nil
		}
	}
	return fmt.Errorf("--profile %q: want one of %s", p, strings.Join(Profiles, ", "))
}

// Save rewrites run.json (for settings changed after init, like the profile).
func (d Dir) Save() error {
	b, _ := json.MarshalIndent(d.Config, "", "  ")
	tmp := filepath.Join(d.Path, "run.json.tmp")
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(d.Path, "run.json"))
}

// Create makes a new run directory. It refuses to overwrite an existing run.
func Create(path string, cfg Config) (Dir, error) {
	if strings.TrimSpace(cfg.Company) == "" && len(cfg.Domains) == 0 {
		return Dir{}, errors.New("need --company and/or --domain")
	}
	if _, err := os.Stat(filepath.Join(path, "run.json")); err == nil {
		return Dir{}, fmt.Errorf("%s already contains a run", path)
	}
	if err := os.MkdirAll(filepath.Join(path, "raw"), 0o750); err != nil {
		return Dir{}, err
	}
	cfg.Created = time.Now().UTC().Format(time.RFC3339)
	b, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(filepath.Join(path, "run.json"), b, 0o640); err != nil {
		return Dir{}, err
	}
	return Dir{Path: path, Config: cfg}, nil
}

// Open loads an existing run directory.
func Open(path string) (Dir, error) {
	b, err := os.ReadFile(filepath.Join(path, "run.json"))
	if err != nil {
		return Dir{}, fmt.Errorf("not a run directory (%w)", err)
	}
	var cfg Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return Dir{}, err
	}
	return Dir{Path: path, Config: cfg}, nil
}
