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
}

type task struct {
	c Collector
	e store.Entity
}

// Run loops until a round schedules no work or MaxRounds is reached.
func (en *Engine) Run(ctx context.Context) error {
	if err := en.Env.Store.ResetRunning(); err != nil {
		return err
	}
	// Engine gaps describe the previous invocation (round budget, token); this
	// run re-adds whatever still applies.
	if err := en.Env.Store.DeleteGaps("engine"); err != nil {
		return err
	}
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
				return en.Env.Store.AddGap("engine", "run", fmt.Sprintf("finalizers still changing the graph after %d idle rounds", maxIdleRounds))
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
	return en.Env.Store.AddGap("engine", "run", fmt.Sprintf("stopped at --rounds %d before reaching a fixed point", en.Opts.MaxRounds))
}

// maxIdleRounds bounds consecutive finalizer-only rounds.
const maxIdleRounds = 20

func (en *Engine) plan() ([]task, error) {
	ents, err := en.Env.Store.Entities("")
	if err != nil {
		return nil, err
	}
	var tasks []task
	for _, c := range en.Collectors {
		if len(en.Opts.Only) > 0 && !en.Opts.Only[c.Name()] {
			continue
		}
		for _, e := range ents {
			if e.Depth > en.Opts.MaxDepth || !c.Accepts(en.Env, e) {
				continue
			}
			st, attempts, err := en.Env.Store.JobState(c.Name(), e.ID)
			if err != nil {
				return nil, err
			}
			if st == "done" || (st == "error" && attempts >= en.Opts.MaxAttempts) {
				continue
			}
			if _, seen := en.skipped.Load(fmt.Sprint(c.Name(), "|", e.ID)); seen {
				continue
			}
			tasks = append(tasks, task{c, e})
		}
	}
	// Strongest entities first, so budget limits cut the long tail.
	sort.SliceStable(tasks, func(i, j int) bool { return tasks[i].e.Points > tasks[j].e.Points })
	return tasks, nil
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
	case errors.Is(err, ErrNotConfigured), errors.Is(err, ErrOverBudget):
		state, msg = "skipped", err.Error()
		en.skipped.Store(fmt.Sprint(name, "|", t.e.ID), true)
		_ = s.AddJobGap(name, t.e.ID, subject, "skipped: "+err.Error())
		if errors.Is(err, ErrOverBudget) {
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
