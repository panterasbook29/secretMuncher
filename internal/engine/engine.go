// Package engine runs collectors over the entity graph until nothing new appears.
//
// Each round, every collector is offered every entity it accepts that it has not
// already processed. Collectors emit entities, evidence and edges. Scores are the
// sum of evidence points, so an entity can become eligible for a collector in a
// later round once enough evidence has accumulated (for example an org found by
// search only gets its repos listed after its profile proves domain ownership).
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/run"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Tiers on the shared points scale.
const (
	Confirmed = 8.0
	Probable  = 5.0
	Possible  = 2.0
)

// Tier names a score.
func Tier(points float64) string {
	switch {
	case points >= Confirmed:
		return "confirmed"
	case points >= Probable:
		return "probable"
	case points >= Possible:
		return "possible"
	case points < 0:
		return "rejected"
	}
	return "unscored"
}

// Env is shared state handed to collectors.
type Env struct {
	Run    run.Dir
	Store  *store.Store
	HTTP   *fetch.Client
	GitHub *github.Client
	Log    *slog.Logger
	// RoE is the parsed roe.json of the run, nil when there is none.
	RoE *run.RoE
}

// ErrNotConfigured means a collector's tool or API key is missing. The job is
// marked skipped (with the reason as a gap) and is retried on the next run
// instead of burning retry attempts.
var ErrNotConfigured = errors.New("not configured")

// ErrOverBudget means a run-wide limit (clones, disk) stopped the job. It is
// handled like ErrNotConfigured, so raising the limit and running again picks
// the job up.
var ErrOverBudget = errors.New("over budget")

// Finalizer runs when a round schedules no work. It derives new entities from the
// whole graph (for example email addresses from an inferred format) and returns
// how many it created; the engine keeps looping while finalizers create entities.
type Finalizer func(ctx context.Context, env *Env) (int, error)

// Collector expands one entity.
type Collector interface {
	Name() string
	// Accepts decides whether the collector should run on e (kind, platform, score...).
	Accepts(env *Env, e store.Entity) bool
	Run(ctx context.Context, env *Env, e store.Entity, out *Out) error
}

// ActiveCollector is implemented by collectors that may send requests to the
// assessed company's own hosts. Active collectors that return true run only
// when the run has --active (Config.Active). Otherwise the engine creates no
// job rows for them, so the first run with --active picks every entity up.
type ActiveCollector interface {
	Active() bool
}

// SourceCollector is implemented by collectors that belong to a source the
// operator can turn off with --disable (Config.Sources).
type SourceCollector interface {
	Source() string
}

// IsActive reports whether c contacts the assessed company's own hosts.
func IsActive(c Collector) bool {
	a, ok := c.(ActiveCollector)
	return ok && a.Active()
}

// SourceOf returns the source c belongs to, "" when it cannot be turned off.
func SourceOf(c Collector) string {
	if s, ok := c.(SourceCollector); ok {
		return s.Source()
	}
	return ""
}

// AnchorDepth is the depth of an address on a seed domain and of the person
// behind it (domain 0, address 1, person 2), wherever the address was found.
// Such entities are anchored by the operator's domain, not by the chain that
// reached them, so --max-depth does not cut them.
const AnchorDepth = 2

// Out is the emitter a collector writes to while processing one entity.
type Out struct {
	env       *Env
	collector string
	parent    store.Entity
	New       int // entities created by this job
}

// Entity upserts a child entity one level deeper than the parent.
func (o *Out) Entity(kind, platform, key, label string, data map[string]any) (int64, error) {
	id, created, err := o.env.Store.UpsertEntity(kind, platform, key, label, data, o.parent.Depth+1)
	if created {
		o.New++
	}
	return id, err
}

// EntityAt upserts a child entity at an explicit depth, for entities anchored
// closer to the seeds than the parent (see AnchorDepth). The depth used is the
// smaller of depth and the parent's depth + 1, and an existing entity only
// ever moves up, so a deep entity re-emitted here becomes plannable again.
func (o *Out) EntityAt(kind, platform, key, label string, data map[string]any, depth int) (int64, error) {
	if depth < 1 {
		return 0, fmt.Errorf("entity %s:%s:%s: depth %d (depth 0 is for operator seeds)", kind, platform, key, depth)
	}
	id, created, err := o.env.Store.UpsertEntity(kind, platform, key, label, data, min(depth, o.parent.Depth+1))
	if created {
		o.New++
	}
	return id, err
}

// Evidence records a fact about an entity.
func (o *Out) Evidence(entityID int64, feature, value string, points float64, url string) error {
	return o.env.Store.AddEvidence(store.Evidence{
		EntityID: entityID, Collector: o.collector, Feature: feature, Value: value, Points: points, URL: url,
	})
}

// Match records evidence that a person and an account are the same human.
func (o *Out) Match(personID, accountID int64, feature, value string, points float64, url string) error {
	if personID == 0 || accountID == 0 {
		return nil
	}
	return o.env.Store.AddMatch(store.Match{
		PersonID: personID, AccountID: accountID, Collector: o.collector, Feature: feature, Value: value, Points: points, URL: url,
	})
}

// Edge links two entities.
func (o *Out) Edge(src, dst int64, rel string) error { return o.env.Store.AddEdge(src, dst, rel) }

// Gap records a coverage gap.
func (o *Out) Gap(subject, reason string) {
	if err := o.env.Store.AddJobGap(o.collector, o.parent.ID, subject, reason); err != nil {
		o.env.Log.Error("record gap", "err", err)
	}
	o.env.Log.Warn("gap", "collector", o.collector, "subject", subject, "reason", reason)
}

// Parent is the entity being processed.
func (o *Out) Parent() store.Entity { return o.parent }

// Options control a run.
type Options struct {
	MaxRounds   int
	MaxDepth    int
	Concurrency int
	MaxAttempts int
	Only        map[string]bool // collector names; empty = all
}

// Engine schedules collectors.
type Engine struct {
	Env        *Env
	Collectors []Collector
	Finalizers []Finalizer
	Opts       Options

	skipped sync.Map // collector|entity not to retry during this invocation (failed or not configured)
	held    *held    // work the latest plan held back, written as engine gaps when Run ends
}

// held counts the (collector, entity) pairs the latest plan did not schedule
// for a reason the operator controls. Each count is rebuilt by every plan, so
// an entity is never counted twice across rounds and one that becomes
// plannable later (a lowered depth, say) drops out.
type held struct {
	depth    map[string]int // collector -> entities past --max-depth
	inactive map[string]int // active collector -> entities waiting for --active
	disabled map[string]int // source -> entities waiting for --enable
}

func newHeld() *held {
	return &held{depth: map[string]int{}, inactive: map[string]int{}, disabled: map[string]int{}}
}

type task struct {
	c Collector
	e store.Entity
}

// Run loops until a round schedules no work or MaxRounds is reached.
func (en *Engine) Run(ctx context.Context) (err error) {
	if err := en.Env.Store.ResetRunning(); err != nil {
		return err
	}
	// Engine gaps describe the previous invocation (round budget, token); this
	// run re-adds whatever still applies.
	if err := en.Env.Store.DeleteGaps("engine"); err != nil {
		return err
	}
	en.held = nil
	defer func() {
		if herr := en.writeHeld(); herr != nil {
			err = errors.Join(err, herr)
		}
	}()
	// Only rounds that run jobs count; idle rounds that only run finalizers are
	// bounded separately so a finalizer that never settles cannot loop forever.
	idle := 0
	for round := 1; round <= en.Opts.MaxRounds; {
		tasks, err := en.plan()
		if err != nil {
			return err
		}
		if len(tasks) == 0 {
			created := 0
			for _, f := range en.Finalizers {
				n, err := f(ctx, en.Env)
				if err != nil {
					return err
				}
				created += n
			}
			if created == 0 {
				en.Env.Log.Info("fixed point reached", "round", round)
				return nil
			}
			en.Env.Log.Info("finalizers derived new entities", "n", created)
			if idle++; idle > maxIdleRounds {
				return en.stop(fmt.Sprintf("finalizers still changing the graph after %d idle rounds", maxIdleRounds))
			}
			continue
		}
		idle = 0
		en.Env.Log.Info("round", "n", round, "jobs", len(tasks))
		if err := en.execute(ctx, tasks); err != nil {
			return err
		}
		round++
	}
	en.Env.Log.Warn("stopped at max rounds; frontier may not be exhausted", "max", en.Opts.MaxRounds)
	return en.stop(fmt.Sprintf("stopped at --rounds %d before reaching a fixed point", en.Opts.MaxRounds))
}

// stop ends a run that did not reach a fixed point. The last plan predates
// the entities the last round or finalizer pass created, so it plans once more
// and the held-back counts describe the graph as it is left.
func (en *Engine) stop(reason string) error {
	if _, err := en.plan(); err != nil {
		return err
	}
	return en.Env.Store.AddGap("engine", "run", reason)
}

// maxIdleRounds bounds consecutive finalizer-only rounds.
const maxIdleRounds = 20

// Reasons a collector is held back for the whole invocation.
const (
	gateNone = iota
	gateDisabled
	gateInactive
)

// gate decides whether the operator's configuration lets c run at all. Gated
// collectors get no job rows, so nothing blocks them once the gate opens.
func (en *Engine) gate(c Collector) int {
	cfg := en.Env.Run.Config
	if src := SourceOf(c); src != "" && !cfg.SourceEnabled(src) {
		return gateDisabled
	}
	if IsActive(c) && !cfg.Active {
		return gateInactive
	}
	return gateNone
}

func (en *Engine) plan() ([]task, error) {
	ents, err := en.Env.Store.Entities("")
	if err != nil {
		return nil, err
	}
	h := newHeld()
	var tasks []task
	for _, c := range en.Collectors {
		g := en.gate(c)
		if g == gateDisabled {
			h.disabled[SourceOf(c)] += 0 // listed in coverage even with nothing waiting
		}
		// --only narrows one invocation, it does not change what the run is
		// configured to do. Gated collectors are still counted, and so is the
		// depth cut of the collectors left out: engine gaps are rebuilt by
		// every invocation, so skipping them would drop their depth gap.
		notOnly := g == gateNone && len(en.Opts.Only) > 0 && !en.Opts.Only[c.Name()]
		for _, e := range ents {
			deep := e.Depth > en.Opts.MaxDepth
			if (deep && g != gateNone) || (notOnly && !deep) || !c.Accepts(en.Env, e) {
				continue
			}
			pending, err := en.pending(c, e)
			if err != nil {
				return nil, err
			}
			if !pending {
				continue
			}
			switch {
			case g == gateDisabled:
				h.disabled[SourceOf(c)]++
				continue
			case g == gateInactive:
				h.inactive[c.Name()]++
				continue
			case deep:
				h.depth[c.Name()]++
				continue
			}
			if _, seen := en.skipped.Load(fmt.Sprint(c.Name(), "|", e.ID)); seen {
				continue
			}
			tasks = append(tasks, task{c, e})
		}
	}
	en.held = h
	// Strongest entities first, so budget limits cut the long tail.
	sort.SliceStable(tasks, func(i, j int) bool { return tasks[i].e.Points > tasks[j].e.Points })
	return tasks, nil
}

// pending reports whether the job (c, e) still has work: it is not done and
// has attempts left.
func (en *Engine) pending(c Collector, e store.Entity) (bool, error) {
	st, attempts, err := en.Env.Store.JobState(c.Name(), e.ID)
	if err != nil {
		return false, err
	}
	return st != "done" && !(st == "error" && attempts >= en.Opts.MaxAttempts), nil
}

// writeHeld records one engine gap per collector (or per disabled source) for
// the work the latest plan held back. Engine gaps are deleted when Run starts,
// so each invocation writes them once.
func (en *Engine) writeHeld() error {
	h := en.held
	if h == nil {
		return nil
	}
	s := en.Env.Store
	var errs []error
	for _, name := range sortedKeys(h.depth) {
		errs = append(errs, s.AddGap("engine", "collector:"+name,
			fmt.Sprintf("%d entities past --max-depth %d were not expanded", h.depth[name], en.Opts.MaxDepth)))
	}
	for _, name := range sortedKeys(h.inactive) {
		errs = append(errs, s.AddGap("engine", "collector:"+name,
			fmt.Sprintf("needs --active (rules of engagement: contacts the company's own hosts): %d entities waiting", h.inactive[name])))
	}
	for _, src := range sortedKeys(h.disabled) {
		errs = append(errs, s.AddGap("engine", "source:"+src,
			fmt.Sprintf("disabled by operator (--enable %s to run it): %d entities waiting", src, h.disabled[src])))
	}
	return errors.Join(errs...)
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (en *Engine) execute(ctx context.Context, tasks []task) error {
	sem := make(chan struct{}, max(1, en.Opts.Concurrency))
	var wg sync.WaitGroup
	for _, t := range tasks {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(t task) {
			defer func() { <-sem; wg.Done() }()
			en.one(ctx, t)
		}(t)
	}
	wg.Wait()
	return ctx.Err()
}

func (en *Engine) one(ctx context.Context, t task) {
	s := en.Env.Store
	name := t.c.Name()
	if err := s.StartJob(name, t.e.ID); err != nil {
		en.Env.Log.Error("start job", "err", err)
		return
	}
	// Gaps describe the latest run of a job only.
	if err := s.ClearJobGaps(name, t.e.ID, t.e.Key); err != nil {
		en.Env.Log.Error("clear gaps", "err", err)
	}
	out := &Out{env: en.Env, collector: name, parent: t.e}
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("panic: %v", r)
			}
		}()
		return t.c.Run(ctx, en.Env, t.e, out)
	}()
	subject := t.e.Kind + ":" + t.e.Platform + ":" + t.e.Key
	state, msg := "done", ""
	_ = s.ResolveJobGaps(name, subject) // gaps recorded before they had an entity_id
	switch {
	case err == nil:
		en.Env.Log.Debug("job done", "collector", name, "entity", t.e.Key, "new", out.New)
	case errors.Is(err, ErrNotConfigured), errors.Is(err, ErrOverBudget),
		errors.Is(err, fetch.ErrGuard), errors.Is(err, fetch.ErrBudgetExhausted):
		// A guard refusal (needs --active) and a spent request budget are the
		// operator's settings at work, not failures: skip, record the gap, and
		// run again once the setting changes.
		state, msg = "skipped", err.Error()
		en.skipped.Store(fmt.Sprint(name, "|", t.e.ID), true)
		_ = s.AddJobGap(name, t.e.ID, subject, "skipped: "+err.Error())
		if errors.Is(err, ErrOverBudget) || errors.Is(err, fetch.ErrBudgetExhausted) {
			en.Env.Log.Debug("over budget", "collector", name, "entity", subject, "reason", err)
		} else {
			en.Env.Log.Warn("collector not configured", "collector", name, "reason", err)
		}
	case ctx.Err() != nil:
		// Interrupted, not failed: do not spend an attempt or record a gap.
		if err := s.AbortJob(name, t.e.ID); err != nil {
			en.Env.Log.Error("abort job", "err", err)
		}
		return
	default:
		state, msg = "error", err.Error()
		en.skipped.Store(fmt.Sprint(name, "|", t.e.ID), true) // retry on the next invocation, not the next round
		_ = s.AddJobGap(name, t.e.ID, subject, store.JobGapPrefix+err.Error())
		en.Env.Log.Warn("job failed", "collector", name, "entity", subject, "err", err)
	}
	if err := s.FinishJob(name, t.e.ID, state, msg); err != nil {
		en.Env.Log.Error("finish job", "err", err)
	}
}

// NewOut builds an emitter outside the scheduler (tests and one-off tools).
func NewOut(env *Env, collector string, parent store.Entity) *Out {
	return &Out{env: env, collector: collector, parent: parent}
}
