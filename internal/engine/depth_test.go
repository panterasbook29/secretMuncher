package engine

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/run"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// fake is a configurable collector. It accepts entities of one kind and
// counts the entities it ran on.
type fake struct {
	name   string
	kind   string
	active bool
	source string
	run    func(out *Out, e store.Entity) error

	mu   sync.Mutex
	seen map[string]int
}

func (f *fake) Name() string                        { return f.name }
func (f *fake) Accepts(_ *Env, e store.Entity) bool { return e.Kind == f.kind }
func (f *fake) Active() bool                        { return f.active }
func (f *fake) Source() string                      { return f.source }
func (f *fake) Run(_ context.Context, _ *Env, e store.Entity, out *Out) error {
	f.mu.Lock()
	if f.seen == nil {
		f.seen = map[string]int{}
	}
	f.seen[e.Key]++
	f.mu.Unlock()
	if f.run != nil {
		return f.run(out, e)
	}
	return nil
}

func (f *fake) runs() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.seen {
		n += c
	}
	return n
}

// plain hides the optional interfaces, as an existing collector has none.
type plain struct{ f *fake }

func (p plain) Name() string                          { return p.f.Name() }
func (p plain) Accepts(env *Env, e store.Entity) bool { return p.f.Accepts(env, e) }
func (p plain) Run(ctx context.Context, env *Env, e store.Entity, out *Out) error {
	return p.f.Run(ctx, env, e, out)
}

func newEngine(t *testing.T, cfg run.Config, cs ...Collector) *Engine {
	t.Helper()
	dir := t.TempDir()
	s, err := store.Open(filepath.Join(dir, "run.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return &Engine{
		Env:        &Env{Run: run.Dir{Path: dir, Config: cfg}, Store: s, Log: slog.New(slog.NewTextHandler(io.Discard, nil))},
		Collectors: cs,
		Opts:       Options{MaxRounds: 10, MaxDepth: 8, Concurrency: 2, MaxAttempts: 2},
	}
}

func upsert(t *testing.T, s *store.Store, kind, key string, depth int) int64 {
	t.Helper()
	id, _, err := s.UpsertEntity(kind, "", key, key, nil, depth)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func depthOf(t *testing.T, s *store.Store, kind, key string) int {
	t.Helper()
	id, err := s.Lookup(kind, "", key)
	if err != nil || id == 0 {
		t.Fatalf("lookup %s %s: id %d err %v", kind, key, id, err)
	}
	e, err := s.Entity(id)
	if err != nil {
		t.Fatal(err)
	}
	return e.Depth
}

// engineGaps returns the engine gaps keyed by subject.
func engineGaps(t *testing.T, s *store.Store) map[string][]string {
	t.Helper()
	gaps, err := s.Gaps()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, g := range gaps {
		if g.Collector == "engine" {
			out[g.Subject] = append(out[g.Subject], g.Reason)
		}
	}
	return out
}

// An address found in a repo at depth 6 lands at AnchorDepth, and a copy of it
// that was cut at depth 9 is lowered and expanded in the same run.
func TestEntityAtAnchorsDeepAddress(t *testing.T) {
	harvest := &fake{name: "harvest", kind: "repo", run: func(out *Out, e store.Entity) error {
		_, err := out.EntityAt("email", "", "dev@example.com", "", nil, AnchorDepth)
		return err
	}}
	expand := &fake{name: "expand", kind: "email"}
	en := newEngine(t, run.Config{}, harvest, expand)
	s := en.Env.Store
	upsert(t, s, "repo", "acme/app", 6)
	upsert(t, s, "email", "dev@example.com", 9)
	upsert(t, s, "email", "other@example.com", 9)

	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := depthOf(t, s, "email", "dev@example.com"); d != AnchorDepth {
		t.Fatalf("anchored address depth %d, want %d", d, AnchorDepth)
	}
	if expand.seen["dev@example.com"] != 1 {
		t.Fatalf("anchored address was not expanded: %v", expand.seen)
	}
	if expand.seen["other@example.com"] != 0 {
		t.Fatal("an address past --max-depth was expanded")
	}
	// Only the address that stayed deep is reported.
	g := engineGaps(t, s)["collector:expand"]
	if len(g) != 1 || !strings.HasPrefix(g[0], "1 entities past --max-depth 8") {
		t.Fatalf("depth gap for expand: %q", g)
	}
}

// EntityAt never moves an entity deeper, and never deeper than parent + 1.
func TestEntityAtNeverRaisesDepth(t *testing.T) {
	en := newEngine(t, run.Config{})
	s := en.Env.Store
	upsert(t, s, "email", "a@example.com", 1)
	out := NewOut(en.Env, "t", store.Entity{Depth: 0})
	if _, err := out.EntityAt("email", "", "a@example.com", "", nil, 5); err != nil {
		t.Fatal(err)
	}
	if d := depthOf(t, s, "email", "a@example.com"); d != 1 {
		t.Fatalf("depth raised to %d", d)
	}
	// The parent bound wins over a deeper anchor.
	if _, err := out.EntityAt("email", "", "b@example.com", "", nil, 5); err != nil {
		t.Fatal(err)
	}
	if d := depthOf(t, s, "email", "b@example.com"); d != 1 {
		t.Fatalf("new entity depth %d, want parent+1 = 1", d)
	}
	if _, err := out.EntityAt("email", "", "c@example.com", "", nil, 0); err == nil {
		t.Fatal("depth 0 accepted")
	}
	if out.New != 1 {
		t.Fatalf("New = %d, want 1", out.New)
	}
	changed, err := s.LowerDepth(mustLookup(t, s, "email", "a@example.com"), 4)
	if err != nil || changed {
		t.Fatalf("LowerDepth raised or failed: changed %v err %v", changed, err)
	}
}

func mustLookup(t *testing.T, s *store.Store, kind, key string) int64 {
	t.Helper()
	id, err := s.Lookup(kind, "", key)
	if err != nil || id == 0 {
		t.Fatalf("lookup %s: %d %v", key, id, err)
	}
	return id
}

// A depth-9 repo gives exactly one engine gap per collector that accepts it,
// over several rounds and two invocations. A deep job already done, or a
// collector that does not accept the entity, is not counted.
func TestDepthGapOncePerCollector(t *testing.T) {
	// spawn makes the run take several rounds.
	spawn := &fake{name: "spawn", kind: "domain", run: func(out *Out, e store.Entity) error {
		if e.Depth < 3 {
			_, err := out.Entity("domain", "", fmt.Sprintf("d%d.example.com", e.Depth+1), "", nil)
			return err
		}
		return nil
	}}
	mirror := &fake{name: "mirror", kind: "repo"}
	scan := &fake{name: "scan", kind: "repo"}
	other := &fake{name: "people", kind: "person"}
	en := newEngine(t, run.Config{}, spawn, mirror, scan, other)
	s := en.Env.Store
	upsert(t, s, "domain", "example.com", 0)
	upsert(t, s, "repo", "deep/one", 9)
	done := upsert(t, s, "repo", "deep/two", 9)
	// scan finished deep/two in an earlier run with a larger --max-depth.
	if err := s.StartJob("scan", done); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishJob("scan", done, "done", ""); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		if err := en.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		g := engineGaps(t, s)
		if len(g) != 2 {
			t.Fatalf("invocation %d: engine gaps %v, want one each for mirror and scan", i, g)
		}
		if r := g["collector:mirror"]; len(r) != 1 || r[0] != "2 entities past --max-depth 8 were not expanded" {
			t.Fatalf("mirror gap %q", r)
		}
		if r := g["collector:scan"]; len(r) != 1 || r[0] != "1 entities past --max-depth 8 were not expanded" {
			t.Fatalf("scan gap %q", r)
		}
	}
	if spawn.runs() != 4 || mirror.runs() != 0 || scan.runs() != 0 {
		t.Fatalf("runs: spawn %d mirror %d scan %d", spawn.runs(), mirror.runs(), scan.runs())
	}
}

// The depth gap is also written when --rounds stops the run, and counts the
// entities the last round created.
func TestDepthGapAtMaxRounds(t *testing.T) {
	chain := &fake{name: "chain", kind: "domain", run: func(out *Out, e store.Entity) error {
		_, err := out.Entity("domain", "", fmt.Sprintf("d%d.example.com", e.Depth+1), "", nil)
		return err
	}}
	en := newEngine(t, run.Config{}, chain)
	en.Opts.MaxDepth, en.Opts.MaxRounds = 1, 2
	upsert(t, en.Env.Store, "domain", "example.com", 0)
	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	g := engineGaps(t, en.Env.Store)
	if r := g["collector:chain"]; len(r) != 1 || !strings.HasPrefix(r[0], "1 entities past --max-depth 1") {
		t.Fatalf("depth gap at max rounds: %v", g)
	}
	if r := g["run"]; len(r) != 1 || !strings.Contains(r[0], "--rounds 2") {
		t.Fatalf("round gap: %v", g)
	}
}

// A later --only invocation deletes the engine gaps of the last run. The depth
// cut of the collectors it leaves out must be reported again, not dropped.
func TestDepthGapKeptUnderOnly(t *testing.T) {
	mirror := &fake{name: "mirror", kind: "repo"}
	scan := &fake{name: "scan", kind: "repo"}
	en := newEngine(t, run.Config{}, mirror, scan)
	upsert(t, en.Env.Store, "repo", "acme/app", 3)
	upsert(t, en.Env.Store, "repo", "deep/one", 9)
	en.Opts.Only = map[string]bool{"scan": true}
	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if mirror.runs() != 0 || scan.runs() != 1 {
		t.Fatalf("runs under --only: mirror %d scan %d", mirror.runs(), scan.runs())
	}
	g := engineGaps(t, en.Env.Store)
	want := "1 entities past --max-depth 8 were not expanded"
	for _, c := range []string{"collector:mirror", "collector:scan"} {
		if r := g[c]; len(r) != 1 || r[0] != want {
			t.Fatalf("%s depth gap under --only: %v", c, g)
		}
	}
}

// A finalizer that keeps creating deep entities stops the run at the idle
// limit. The depth gap still counts what its last pass created.
func TestDepthGapAtIdleLimit(t *testing.T) {
	mirror := &fake{name: "mirror", kind: "repo"}
	en := newEngine(t, run.Config{}, mirror)
	n := 0
	en.Finalizers = []Finalizer{func(_ context.Context, env *Env) (int, error) {
		n++
		_, _, err := env.Store.UpsertEntity("repo", "", fmt.Sprintf("deep/r%d", n), "", nil, 9)
		return 1, err
	}}
	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	g := engineGaps(t, en.Env.Store)
	want := fmt.Sprintf("%d entities past --max-depth 8 were not expanded", n)
	if r := g["collector:mirror"]; len(r) != 1 || r[0] != want {
		t.Fatalf("depth gap at the idle limit: %v, want %q", g, want)
	}
	if r := g["run"]; len(r) != 1 || !strings.Contains(r[0], "idle rounds") {
		t.Fatalf("idle gap: %v", g)
	}
}

// Without --active an active collector never runs, leaves no job rows and
// writes one gap. After --active it runs on every waiting entity.
func TestActiveCollectorGate(t *testing.T) {
	probe := &fake{name: "selfhosted_probe", kind: "host", active: true}
	passive := &fake{name: "dns", kind: "host"}
	en := newEngine(t, run.Config{}, probe, passive)
	s := en.Env.Store
	a := upsert(t, s, "host", "git.example.com", 2)
	upsert(t, s, "host", "ci.example.com", 3)
	upsert(t, s, "host", "deep.example.com", 9)

	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if probe.runs() != 0 {
		t.Fatalf("active collector ran %d times without --active", probe.runs())
	}
	if passive.runs() != 2 {
		t.Fatalf("passive collector ran %d times, want 2", passive.runs())
	}
	if st, _, _ := s.JobState("selfhosted_probe", a); st != "" {
		t.Fatalf("job row %q left for a gated collector", st)
	}
	g := engineGaps(t, s)
	want := "needs --active (rules of engagement: contacts the company's own hosts): 2 entities waiting"
	if r := g["collector:selfhosted_probe"]; len(r) != 1 || r[0] != want {
		t.Fatalf("active gap: %v", g)
	}

	en2 := newEngine(t, run.Config{}, probe, passive)
	en2.Env.Store = s
	en2.Env.Run.Config.Active = true
	if err := en2.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if probe.runs() != 2 {
		t.Fatalf("active collector ran %d times after --active, want 2", probe.runs())
	}
	// The needs --active gap is gone. The deep host is reported against the
	// depth limit only now that the collector may run.
	g = engineGaps(t, s)
	if r := g["collector:selfhosted_probe"]; len(r) != 1 || r[0] != "1 entities past --max-depth 8 were not expanded" {
		t.Fatalf("gaps after --active: %v", g)
	}
}

// A disabled source never runs and is listed once in coverage, even with
// nothing waiting. Enabled again, its jobs run.
func TestDisabledSource(t *testing.T) {
	pkgs := &fake{name: "npm_packages", kind: "account", source: "npm"}
	scopes := &fake{name: "npm_scopes", kind: "org", source: "npm"}
	hf := &fake{name: "hf_orgs", kind: "org", source: "huggingface"}
	gated := &fake{name: "npm_private", kind: "account", source: "npm", active: true}
	cfg := run.Config{Sources: map[string]bool{"npm": false, "huggingface": false}}
	en := newEngine(t, cfg, pkgs, scopes, hf, gated)
	s := en.Env.Store
	upsert(t, s, "account", "alice", 3)
	upsert(t, s, "account", "bob", 3)

	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if pkgs.runs()+scopes.runs()+hf.runs()+gated.runs() != 0 {
		t.Fatal("a disabled source ran")
	}
	g := engineGaps(t, s)
	// npm_packages and npm_private both wait on alice and bob.
	if r := g["source:npm"]; len(r) != 1 || !strings.HasPrefix(r[0], "disabled by operator") || !strings.HasSuffix(r[0], ": 4 entities waiting") {
		t.Fatalf("npm gap: %v", g)
	}
	if r := g["source:huggingface"]; len(r) != 1 || !strings.HasSuffix(r[0], ": 0 entities waiting") {
		t.Fatalf("huggingface gap: %v", g)
	}
	if _, ok := g["collector:npm_private"]; ok {
		t.Fatal("a disabled source also reported as needing --active")
	}

	en.Env.Run.Config.Sources["npm"] = true
	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if pkgs.runs() != 2 || gated.runs() != 0 {
		t.Fatalf("after --enable npm: npm_packages %d, npm_private %d", pkgs.runs(), gated.runs())
	}
	g = engineGaps(t, s)
	if _, ok := g["source:npm"]; ok {
		t.Fatalf("disabled gap kept after --enable: %v", g)
	}
	if r := g["collector:npm_private"]; len(r) != 1 || !strings.HasSuffix(r[0], ": 2 entities waiting") {
		t.Fatalf("npm_private gap: %v", g)
	}
}

// --only does not hide a gated collector from coverage, and collectors without
// the optional interfaces are never gated.
func TestOnlyAndPlainCollectors(t *testing.T) {
	probe := &fake{name: "probe", kind: "host", active: true}
	p := plain{&fake{name: "legacy", kind: "host", active: true, source: "x"}}
	en := newEngine(t, run.Config{Sources: map[string]bool{"x": false}}, probe, p)
	en.Opts.Only = map[string]bool{"legacy": true}
	upsert(t, en.Env.Store, "host", "git.example.com", 2)
	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p.f.runs() != 1 {
		t.Fatalf("plain collector ran %d times", p.f.runs())
	}
	g := engineGaps(t, en.Env.Store)
	if len(g["collector:probe"]) != 1 || len(g) != 1 {
		t.Fatalf("gaps with --only: %v", g)
	}
	if IsActive(p) || SourceOf(p) != "" || !IsActive(probe) {
		t.Fatal("optional interface detection")
	}
}

// Eight workers emit the same anchored addresses at once. Every address ends
// at the anchor depth, exists once, and is counted as new exactly once.
func TestEntityAtConcurrent(t *testing.T) {
	var created atomic.Int64
	emit := &fake{name: "emit", kind: "repo", run: func(out *Out, e store.Entity) error {
		for i := 0; i < 10; i++ {
			if _, err := out.EntityAt("email", "", fmt.Sprintf("u%d@example.com", i), "", nil, AnchorDepth); err != nil {
				return err
			}
			if _, err := out.Entity("file", "", e.Key+fmt.Sprint(i), "", nil); err != nil {
				return err
			}
		}
		created.Add(int64(out.New))
		return nil
	}}
	en := newEngine(t, run.Config{}, emit)
	en.Opts.Concurrency = 8
	s := en.Env.Store
	for i := 0; i < 64; i++ {
		upsert(t, s, "repo", fmt.Sprintf("acme/r%d", i), 6)
	}
	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	emails, err := s.Entities("email")
	if err != nil {
		t.Fatal(err)
	}
	if len(emails) != 10 {
		t.Fatalf("%d emails, want 10", len(emails))
	}
	for _, e := range emails {
		if e.Depth != AnchorDepth {
			t.Fatalf("%s at depth %d", e.Key, e.Depth)
		}
	}
	if got, want := created.Load(), int64(10+64*10); got != want {
		t.Fatalf("New summed to %d, want %d", got, want)
	}
}
