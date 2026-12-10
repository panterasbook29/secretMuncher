// Package run manages a run directory: run.json (seeds), run.db, raw/.
package run

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
