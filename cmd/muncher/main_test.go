package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/run"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

type fakeCollector struct {
	name, source string
	active       bool
}

func (f fakeCollector) Name() string                                                      { return f.name }
func (f fakeCollector) Accepts(*engine.Env, store.Entity) bool                            { return false }
func (f fakeCollector) Source() string                                                    { return f.source }
func (f fakeCollector) Active() bool                                                      { return f.active }
func (f fakeCollector) Run(context.Context, *engine.Env, store.Entity, *engine.Out) error { return nil }

var fakes = []engine.Collector{
	fakeCollector{name: "npm_packages", source: "npm"},
	fakeCollector{name: "npm_scopes", source: "npm"},
	fakeCollector{name: "selfhosted_probe", source: "selfhosted", active: true},
	fakeCollector{name: "crtsh"},
}

// flagCmd parses args into a fresh command that carries the shared flags, the
// way init and run register them.
func flagCmd(t *testing.T, args ...string) (*cobra.Command, *roeFlags) {
	t.Helper()
	var rf roeFlags
	c := &cobra.Command{Use: "x"}
	rf.register(c)
	if err := c.ParseFlags(args); err != nil {
		t.Fatal(err)
	}
	return c, &rf
}

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// init --active --roe saves both, and a later --active=false turns it off,
// the way --profile is kept.
func TestActiveRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	roe := writeFile(t, tmp, "roe.json", `{"hosts":["git.example.com"],"ports":[8443]}`)
	dir := filepath.Join(tmp, "run")
	c := initCmd()
	c.SetArgs([]string{"-c", "Example Corp", "-d", "example.com", "-o", dir, "--active", "--roe", roe})
	c.SetOut(&bytes.Buffer{})
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
	d, err := run.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Config.Active || d.Config.RoE != roe {
		t.Fatalf("after init: active %v roe %q", d.Config.Active, d.Config.RoE)
	}
	r, err := loadRoE(d)
	if err != nil || !r.AllowsHost("git.example.com") {
		t.Fatalf("saved RoE does not load: %v", err)
	}

	// A run without the flags changes nothing.
	cmd, rf := flagCmd(t)
	if changed, err := rf.apply(cmd, &d.Config, fakes); err != nil || changed || !d.Config.Active {
		t.Fatalf("no flags: changed %v err %v active %v", changed, err, d.Config.Active)
	}
	cmd, rf = flagCmd(t, "--active=false", "--disable", "npm")
	changed, err := rf.apply(cmd, &d.Config, fakes)
	if err != nil || !changed {
		t.Fatalf("--active=false: changed %v err %v", changed, err)
	}
	if err := d.Save(); err != nil {
		t.Fatal(err)
	}
	if d, err = run.Open(dir); err != nil {
		t.Fatal(err)
	}
	if d.Config.Active || d.Config.SourceEnabled("npm") || d.Config.RoE != roe {
		t.Fatalf("after --active=false: %+v", d.Config)
	}
	cmd, rf = flagCmd(t, "--roe", "")
	if changed, err := rf.apply(cmd, &d.Config, fakes); err != nil || !changed || d.Config.RoE != "" {
		t.Fatalf(`--roe "": changed %v err %v roe %q`, changed, err, d.Config.RoE)
	}
}

// A bad RoE file stops init before the run directory exists.
func TestBadRoERejected(t *testing.T) {
	tmp := t.TempDir()
	roe := writeFile(t, tmp, "roe.json", `{"netblocks":["10.0.0.0/33"]}`)
	dir := filepath.Join(tmp, "run")
	c := initCmd()
	c.SetArgs([]string{"-c", "Example Corp", "-d", "example.com", "-o", dir, "--roe", roe})
	err := c.Execute()
	if err == nil || !strings.Contains(err.Error(), "--roe") || !strings.Contains(err.Error(), "10.0.0.0/33") {
		t.Fatalf("bad RoE: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("run directory created despite a bad RoE (%v)", err)
	}

	// A saved RoE that later breaks stops the run with a hint.
	d := run.Dir{Path: tmp, Config: run.Config{RoE: roe}}
	if _, err := loadRoE(d); err == nil || !strings.Contains(err.Error(), "pass --roe") {
		t.Fatalf("broken saved RoE: %v", err)
	}
	d.Config.RoE = filepath.Join(tmp, "gone.json")
	if _, err := loadRoE(d); err == nil {
		t.Fatal("missing saved RoE accepted")
	}
}

// --enable and --disable accept only declared sources and leave the config
// untouched on error.
func TestSourceFlags(t *testing.T) {
	cfg := run.Config{Active: true}
	cmd, rf := flagCmd(t, "--enable", "npm", "--disable", "selfhosted", "--active=false")
	if _, err := rf.apply(cmd, &cfg, fakes); err != nil {
		t.Fatal(err)
	}
	if !cfg.SourceEnabled("npm") || cfg.SourceEnabled("selfhosted") || cfg.Active {
		t.Fatalf("config %+v", cfg)
	}
	before := cfg
	cmd, rf = flagCmd(t, "--disable", "npn", "--active")
	_, err := rf.apply(cmd, &cfg, fakes)
	if err == nil || !strings.Contains(err.Error(), "npm, selfhosted") {
		t.Fatalf("unknown source: %v", err)
	}
	if cfg.Active != before.Active || !cfg.SourceEnabled("npm") {
		t.Fatalf("config changed by a rejected flag set: %+v", cfg)
	}
	if got := knownSources(fakes); strings.Join(got, ",") != "npm,selfhosted" {
		t.Fatalf("known sources %v", got)
	}
}

func TestPrintCollectors(t *testing.T) {
	var b bytes.Buffer
	printCollectors(&b, fakes)
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("output:\n%s", b.String())
	}
	for i, want := range [][]string{
		{"COLLECTOR", "SOURCE", "ACTIVE"},
		{"npm_packages", "npm", "-"},
		{"npm_scopes", "npm", "-"},
		{"selfhosted_probe", "selfhosted", "active"},
		{"crtsh", "-", "-"},
	} {
		if got := strings.Fields(lines[i]); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("line %d: %q, want %q", i, got, want)
		}
	}
}

// run validates the saved RoE file and every flag before it writes run.json,
// so a rejected invocation leaves the run's settings as they were.
func TestRunRejectsBeforeSaving(t *testing.T) {
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "run")
	if _, err := run.Create(dir, run.Config{Company: "Example Corp", Domains: []string{"example.com"},
		RoE: filepath.Join(tmp, "gone.json")}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	quiet := func() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
	for _, args := range [][]string{
		{dir, "--active", "--profile", "training"},
		{dir, "--active", "--roe", "", "--only", "no_such_collector"},
		{dir, "--active", "--roe", "", "--rounds", "0"},
	} {
		c := runCmd(quiet)
		c.SetArgs(args)
		c.SetOut(io.Discard)
		c.SetErr(io.Discard)
		if err := c.Execute(); err == nil {
			t.Fatalf("%v: accepted", args)
		}
		after, err := os.ReadFile(filepath.Join(dir, "run.json"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("%v: run.json changed by a rejected run:\n%s", args, after)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "run.db")); err == nil {
		t.Fatal("a rejected run opened the database")
	}
}

func TestCompanyHostGuard(t *testing.T) {
	cfg := run.Config{Company: "Example", Domains: []string{"example.com"}}
	g := companyHostGuard(cfg)
	if g == nil {
		t.Fatal("no guard without --active")
	}
	for host, refused := range map[string]bool{
		"example.com":         true,
		"git.example.com":     true,
		"a.b.example.com":     true,
		"example.org":         false,
		"api.github.com":      false,
		"notexample.com":      false,
		"example.com.evil.io": false,
	} {
		if err := g(host); (err != nil) != refused {
			t.Errorf("guard(%q) = %v, want refused=%v", host, err, refused)
		}
	}
	cfg.Active = true
	if companyHostGuard(cfg) != nil {
		t.Error("guard must be off with --active")
	}
}
