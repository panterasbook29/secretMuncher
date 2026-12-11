package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/bigquery"
	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/keys"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// The force-push table (ghdata SPEC part 3) is Truffle Security's public
// BigQuery table of GH Archive push events that moved a branch without adding
// commits. Each row's `before` SHA is an old branch head that may now be
// dangling. It reaches history the /activity API never had (before about
// March 2023) and repos muncher never listed (deleted, renamed, transferred).
//
// Three collectors share the work:
//   - forcepush_plan keeps one archive_slice entity for the table and re-queues
//     it whenever a new company org or employee account appears.
//   - forcepush runs one query for every owner not yet covered and files each
//     row's SHA on its repo entity (an unknown repo becomes a candidate).
//   - forcepush_recover fetches the SHAs of one repo into its mirror.

const (
	fpSource = "bigquery"

	// fpSliceKind is the archive_slice entity kind (CONVENTIONS.md). The
	// platform keeps this slice apart from the GH Archive month slices.
	fpSliceKind     = "archive_slice"
	fpSlicePlatform = "forcepush"
	fpSliceKey      = "pushes"
)

// The table's coordinates. They are fixed, and TableRef checks them anyway.
const (
	fpTableProject = "external-truffle-security-gha"
	fpTableDataset = "force_push_commits"
	fpTableName    = "pushes"
)

// fpCutoff is 2025-10-09T00:00Z. GH Archive dropped size and commits from
// PushEvent payloads that day, so a row after it cannot mean "zero-commit
// push" any more (UNVERIFIED how Truffle's daily job reacted). Such rows only
// say that some push happened. Their old head is still checked against the
// mirror, where an ordinary fast-forward costs one cat-file.
const fpCutoff = 1759968000

// Caps. Variables so tests can lower them.
var (
	fpMaxRows        = 100000 // rows read per query, newest first
	fpMaxSHAsPerRepo = 500    // SHAs filed on one repo (the /activity cap)
	fpMaxLeads       = 200    // unknown repos turned into candidates per query
	fpMaxOwners      = 1000   // owners in one query's array parameter
)

// fpGetenv reads configuration. Tests replace it so a developer's own keys
// file never reaches a test.
var fpGetenv = keys.Get

// fpTune adjusts a new client. Tests shorten its waits.
var fpTune = func(*bigquery.Client) {}

// fpClient builds the BigQuery client. Without MUNCHER_BQ_PROJECT it fails
// before any request, so the job is skipped with a single gap.
func fpClient() (*bigquery.Client, error) {
	project := strings.TrimSpace(fpGetenv("MUNCHER_BQ_PROJECT"))
	if project == "" {
		return nil, fmt.Errorf("%w: set MUNCHER_BQ_PROJECT (billing project) to read the public force-push table", bigquery.ErrNotConfigured)
	}
	auth, err := bigquery.NewTokenSource(fpGetenv)
	if err != nil {
		return nil, err
	}
	c, err := bigquery.New(project, strings.TrimSpace(fpGetenv("MUNCHER_BQ_LOCATION")), auth)
	if err != nil {
		return nil, err
	}
	fpTune(c)
	return c, nil
}

// fpScopes reads MUNCHER_FORCEPUSH_SCOPES (default company,employee). Adding
// owners to the query costs no extra bytes, so employee accounts are in by
// default, as ghdata SPEC 3.3 asks.
func fpScopes() map[string]bool {
	v := strings.TrimSpace(fpGetenv("MUNCHER_FORCEPUSH_SCOPES"))
	if v == "" {
		v = ScopeCompany + "," + ScopeEmployee
	}
	out := map[string]bool{}
	for _, s := range strings.Split(v, ",") {
		out[strings.TrimSpace(strings.ToLower(s))] = true
	}
	return out
}

// fpLoginRe is a GitHub login as muncher stores it (lower case).
var fpLoginRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,38})$`)

// fpRepoNameRe is a GitHub repository name.
var fpRepoNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

// fpOwnerScope reports whether e is an owner to query, and as what: a company
// org or account (the gh_owner_repos rule) or an employee's personal account.
// scopes is read only for an entity that qualifies, because Accepts runs on
// every entity of every round and the variable may live in a keys file.
func fpOwnerScope(e store.Entity, scopes func() map[string]bool) (string, bool) {
	if e.Platform != "github" || !fpLoginRe.MatchString(e.Key) {
		return "", false
	}
	s := ""
	switch {
	case e.Kind == KOrg && e.Points >= engine.Probable && str(e.Data, "gh_type") != "":
		s = ScopeCompany
	case employeeAccount(e):
		s = ScopeEmployee
	default:
		return "", false
	}
	return s, scopes()[s]
}

// fpOwner is one queried owner.
type fpOwner struct {
	entity store.Entity
	scope  string
}

// fpOwners lists the current owners, keyed by login. A company org wins over
// an account of the same login.
func fpOwners(env *engine.Env) (map[string]fpOwner, error) {
	scopes := fpScopes()
	get := func() map[string]bool { return scopes }
	out := map[string]fpOwner{}
	for _, kind := range []string{KOrg, KAccount} {
		es, err := env.Store.Entities(kind)
		if err != nil {
			return nil, err
		}
		for _, e := range es {
			if s, ok := fpOwnerScope(e, get); ok {
				if _, have := out[e.Key]; !have {
					out[e.Key] = fpOwner{entity: e, scope: s}
				}
			}
		}
	}
	return out, nil
}

func fpSlice(env *engine.Env) (store.Entity, error) {
	id, err := env.Store.Lookup(fpSliceKind, fpSlicePlatform, fpSliceKey)
	if err != nil || id == 0 {
		return store.Entity{}, errors.Join(err, errors.New("force-push slice missing"))
	}
	return env.Store.Entity(id)
}

func fpDone(slice store.Entity) map[string]any {
	m, _ := slice.Data["owners_done"].(map[string]any)
	return m
}

// ForcePushPlan keeps the force-push slice and re-queues its query when an
// owner appears that no query covered yet. It sends no request.
type ForcePushPlan struct{}

func (ForcePushPlan) Name() string   { return "forcepush_plan" }
func (ForcePushPlan) Source() string { return fpSource }

func (ForcePushPlan) Accepts(_ *engine.Env, e store.Entity) bool {
	if e.Kind == KCompany {
		return true
	}
	_, ok := fpOwnerScope(e, fpScopes)
	return ok
}

func (ForcePushPlan) Run(_ context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	// Depth 1, like a GH Archive slice: the operator's domain anchors it,
	// not the chain that found the owner.
	id, err := out.EntityAt(fpSliceKind, fpSlicePlatform, fpSliceKey, "force-push table", nil, 1)
	if err != nil || e.Kind == KCompany {
		return err
	}
	slice, err := env.Store.Entity(id)
	if err != nil {
		return err
	}
	if fpDone(slice)[e.Key] != nil {
		return nil
	}
	// A query that is running right now may miss this owner. Deleting the
	// job row makes the slice run again after it, for the owners left.
	return env.Store.ResetJobs(id, ForcePush{}.Name())
}

// ForcePush queries the force-push table for every owner not covered yet.
// Each query is priced by a dry run and held against the byte budget first,
// and its job is saved on the slice, so a rerun reads the same job again
// instead of paying twice.
type ForcePush struct{}

func (ForcePush) Name() string   { return "forcepush" }
func (ForcePush) Source() string { return fpSource }

func (ForcePush) Accepts(_ *engine.Env, e store.Entity) bool {
	return e.Kind == fpSliceKind && e.Platform == fpSlicePlatform
}

// fpPending is the query in flight: its owners and its BigQuery job. It is
// stored as a JSON string, so a save replaces it whole (json_patch would
// merge a stored job_id into a job that dropped it).
type fpPending struct {
	Owners []string     `json:"owners"`
	Job    bigquery.Job `json:"job"`
}

func (ForcePush) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	subject := e.Kind + ":" + e.Platform + ":" + e.Key
	// The engine clears this job's gaps whenever it starts, and every new
	// owner starts it again. The gaps of earlier queries are kept on the slice
	// and written again here, so they never vanish.
	if err := fpReplayGaps(env, e.ID, out, subject); err != nil {
		return err
	}
	c, err := fpClient()
	if err != nil {
		return err
	}
	b, err := bigquery.BudgetFromEnv(env.Store, fpGetenv)
	if err != nil {
		return err
	}
	for queried := false; ; queried = true {
		slice, err := env.Store.Entity(e.ID)
		if err != nil {
			return err
		}
		owners, prev, all, err := fpNextBatch(env, slice, out, subject)
		if err != nil {
			return err
		}
		if len(owners) == 0 {
			if !queried && len(all) == 0 && len(fpDone(slice)) == 0 {
				out.Gap(subject, "no company GitHub org or employee account to query yet")
			}
			return nil
		}
		if err := fpRunBatch(ctx, c, b, env, slice, out, owners, prev, all); err != nil {
			return err
		}
	}
}

// fpNextBatch returns the owners of the next query: a stored query that did
// not finish comes first, with its owners and job unchanged so it is resumed
// rather than paid for again.
func fpNextBatch(env *engine.Env, slice store.Entity, out *engine.Out, subject string) ([]string, *bigquery.Job, map[string]fpOwner, error) {
	all, err := fpOwners(env)
	if err != nil {
		return nil, nil, nil, err
	}
	if p := str(slice.Data, "pending"); p != "" {
		var pend fpPending
		if json.Unmarshal([]byte(p), &pend) == nil && len(pend.Owners) > 0 && fpValidOwners(pend.Owners) {
			var prev *bigquery.Job
			if pend.Job.JobID != "" || pend.Job.RequestID != "" {
				prev = &pend.Job
			}
			return pend.Owners, prev, all, nil
		}
		out.Gap(subject, "stored force-push query state was unreadable and was dropped")
		if err := fpSave(env, slice, map[string]any{"pending": nil}); err != nil {
			return nil, nil, nil, err
		}
	}
	done := fpDone(slice)
	var owners []string
	for login := range all {
		if done[login] == nil {
			owners = append(owners, login)
		}
	}
	sort.Strings(owners)
	if len(owners) > fpMaxOwners {
		owners = owners[:fpMaxOwners]
	}
	return owners, nil, all, nil
}

// fpReplayGaps writes the stored gaps of earlier queries again.
func fpReplayGaps(env *engine.Env, id int64, out *engine.Out, subject string) error {
	slice, err := env.Store.Entity(id)
	if err != nil {
		return err
	}
	m, _ := slice.Data["gaps"].(map[string]any)
	reasons := make([]string, 0, len(m))
	for r := range m {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	for _, r := range reasons {
		out.Gap(subject, r)
	}
	return nil
}

func fpValidOwners(owners []string) bool {
	for _, o := range owners {
		if !fpLoginRe.MatchString(o) {
			return false
		}
	}
	return true
}

func fpSave(env *engine.Env, slice store.Entity, data map[string]any) error {
	_, _, err := env.Store.UpsertEntity(slice.Kind, slice.Platform, slice.Key, "", data, slice.Depth)
	return err
}

// fpQuery is the one statement this collector runs. Owners are a parameter.
// LOWER on repo_org because the table keeps the login's case at push time.
// Newest rows first, so the row and per-repo caps keep recent pushes.
func fpQuery(owners []string) (bigquery.Query, error) {
	table, err := bigquery.TableRef(fpTableProject, fpTableDataset, fpTableName)
	if err != nil {
		return bigquery.Query{}, err
	}
	return bigquery.Query{
		SQL: "SELECT repo_org AS owner, repo_name AS name, `before` AS before_sha, `timestamp` AS pushed FROM " + table +
			" WHERE LOWER(repo_org) IN UNNEST(@owners) ORDER BY `timestamp` DESC",
		Params: []bigquery.Param{bigquery.StringArrayParam("owners", owners)},
	}, nil
}

// errFPRowCap stops reading pages once fpMaxRows rows were taken.
var errFPRowCap = errors.New("force-push row cap reached")

// fpRunBatch runs (or resumes) the query for owners and files its rows.
func fpRunBatch(ctx context.Context, c *bigquery.Client, b *bigquery.Budget, env *engine.Env, slice store.Entity,
	out *engine.Out, owners []string, prev *bigquery.Job, all map[string]fpOwner) error {
	subject := slice.Kind + ":" + slice.Platform + ":" + slice.Key
	q, err := fpQuery(owners)
	if err != nil {
		return err
	}
	save := func(j bigquery.Job) error {
		js, err := json.Marshal(fpPending{Owners: owners, Job: j})
		if err != nil {
			return err
		}
		return fpSave(env, slice, map[string]any{"pending": string(js)})
	}
	agg := newFPRows(owners)
	_, err = c.Run(ctx, q, b, prev, save, agg.page)
	switch {
	case errors.Is(err, bigquery.ErrJobMismatch):
		// Stored by an older query text: it cannot be resumed. Its bytes stay
		// counted, and the next pass starts a new job.
		out.Gap(subject, "a stored force-push job was for a different query and was dropped")
		return fpSave(env, slice, map[string]any{"pending": nil})
	case err != nil && !errors.Is(err, errFPRowCap):
		return fmt.Errorf("force-push table query for %d owners: %w", len(owners), err)
	}
	var gaps []string
	if errors.Is(err, errFPRowCap) {
		gaps = append(gaps, fmt.Sprintf("force-push table: read the newest %d rows only; older rows were not filed", fpMaxRows))
	}
	more, err := fpIngest(env, out, agg, all)
	if err != nil {
		return err
	}
	doneSet, gapSet := map[string]any{}, map[string]any{}
	for _, o := range owners {
		doneSet[o] = true
	}
	for _, g := range append(gaps, more...) {
		out.Gap(subject, g)
		gapSet[g] = true
	}
	env.Log.Info("force-push table", "owners", len(owners), "rows", agg.rows, "repos", len(agg.repos))
	data := map[string]any{"pending": nil, "owners_done": doneSet}
	if len(gapSet) > 0 {
		data["gaps"] = gapSet
	}
	return fpSave(env, slice, data)
}

// fpRepo is the rows of one repository.
type fpRepo struct {
	owner string // lower case login
	label string // owner/name as the table spells it
	shas  map[string]int64
}

// fpRows aggregates rows in memory: one entity write per repo, not per row.
type fpRows struct {
	owners                        map[string]bool // the query's owners
	repos                         map[string]*fpRepo
	rows, badRepo, badSHA, noTime int
	somePush, foreign             int
}

func newFPRows(owners []string) *fpRows {
	a := &fpRows{owners: map[string]bool{}, repos: map[string]*fpRepo{}}
	for _, o := range owners {
		a.owners[o] = true
	}
	return a
}

func (a *fpRows) page(rows []bigquery.Row) error {
	for _, r := range rows {
		if a.rows >= fpMaxRows {
			return errFPRowCap
		}
		a.rows++
		a.add(r)
	}
	return nil
}

// fpRow is one parsed row.
type fpRow struct {
	owner, name, sha string
	label            string // owner/name as the table spells it
	pushed           int64  // Unix seconds, 0 when unknown
}

// parseFPRow checks one row. The table is third-party data, so every field
// is validated before it names an entity or reaches git.
func parseFPRow(r bigquery.Row) (fpRow, error) {
	raw := strings.TrimSpace(fpString(r["owner"]))
	owner := strings.ToLower(raw)
	name := strings.TrimSpace(fpString(r["name"]))
	if !fpLoginRe.MatchString(owner) || !fpRepoNameRe.MatchString(name) || name == "." || name == ".." {
		return fpRow{}, errFPBadRepo
	}
	sha := strings.ToLower(strings.TrimSpace(fpString(r["before_sha"])))
	if !isRecoverableSHA(sha) {
		return fpRow{owner: owner, name: name}, errFPBadSHA
	}
	ts, _ := fpEpoch(r["pushed"])
	return fpRow{owner: owner, name: name, sha: sha, label: raw + "/" + name, pushed: ts}, nil
}

var (
	errFPBadRepo = errors.New("not a GitHub owner and repository name")
	errFPBadSHA  = errors.New("before is not a 40 hex commit SHA")
)

func (a *fpRows) add(r bigquery.Row) {
	row, err := parseFPRow(r)
	switch {
	case errors.Is(err, errFPBadRepo):
		a.badRepo++
		return
	case err != nil:
		a.badSHA++
		return
	case !a.owners[row.owner]:
		// The WHERE clause should make this impossible. A row for someone
		// else's repo must never become a candidate in our scope.
		a.foreign++
		return
	}
	if row.pushed == 0 {
		a.noTime++
	}
	if row.pushed == 0 || row.pushed >= fpCutoff {
		a.somePush++
	}
	key := strings.ToLower(row.owner + "/" + row.name)
	rp := a.repos[key]
	if rp == nil {
		rp = &fpRepo{owner: row.owner, label: row.label, shas: map[string]int64{}}
		a.repos[key] = rp
	}
	if row.pushed >= rp.shas[row.sha] {
		rp.shas[row.sha] = row.pushed
	}
}

func fpString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	}
	return ""
}

// fpEpoch reads the timestamp column. The scanner that documents the table
// reads it as INT64 Unix seconds. That is UNVERIFIED, so a TIMESTAMP column
// (decoded to time.Time), a float, a numeric string, and milli- or
// microsecond integers are accepted too.
func fpEpoch(v any) (int64, bool) {
	var n int64
	switch x := v.(type) {
	case int64:
		n = x
	case float64:
		if math.IsNaN(x) || x > 9e18 || x < -9e18 {
			return 0, false
		}
		n = int64(x)
	case time.Time:
		n = x.Unix()
	case string:
		p, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		if err != nil {
			return 0, false
		}
		n = p
	default:
		return 0, false
	}
	switch {
	case n > 1e14:
		n /= 1e6
	case n > 1e11:
		n /= 1e3
	}
	if n <= 0 {
		return 0, false
	}
	return n, true
}

// fpIngest files every repo's SHAs. A known repo gets them on its entity and
// its recovery re-queued. An unknown repo becomes a candidate in the owner's
// scope, so code_mirror finds out whether it still exists. A deleted one ends
// as a gap in forcepush_recover. It returns the query's gaps.
func fpIngest(env *engine.Env, out *engine.Out, agg *fpRows, owners map[string]fpOwner) ([]string, error) {
	repoKeys := make([]string, 0, len(agg.repos))
	for k := range agg.repos {
		repoKeys = append(repoKeys, k)
	}
	sort.Strings(repoKeys)
	leads, droppedLeads, droppedSHAs, capped := 0, 0, 0, 0
	var gaps []string
	for _, k := range repoKeys {
		rp := agg.repos[k]
		id, err := env.Store.Lookup(KRepo, "github", k)
		if err != nil {
			return nil, err
		}
		if id == 0 {
			if leads >= fpMaxLeads {
				droppedLeads++
				droppedSHAs += len(rp.shas)
				continue
			}
			if id, err = fpLead(env, out, k, rp, owners[rp.owner]); err != nil {
				return nil, err
			}
			leads++
		}
		c, err := fpFile(env, id, rp.shas)
		if err != nil {
			return nil, err
		}
		if c {
			capped++
		}
	}
	if agg.badRepo+agg.badSHA+agg.foreign > 0 {
		gaps = append(gaps, fmt.Sprintf("force-push table: %d rows with an unusable repository name, %d with a before value that is not a 40 hex commit SHA and %d for owners outside the query were ignored", agg.badRepo, agg.badSHA, agg.foreign))
	}
	if agg.somePush > 0 {
		gaps = append(gaps, fmt.Sprintf("force-push table: %d rows are dated after 2025-10-09 (or undated, %d), when GH Archive stopped recording commit counts: they show some push, not a zero-commit force push (table semantics unverified); their old heads are still checked against the mirrors", agg.somePush, agg.noTime))
	}
	if droppedLeads > 0 {
		gaps = append(gaps, fmt.Sprintf("force-push table: %d unknown repositories over the cap of %d candidates were not added (%d commits not checked)", droppedLeads, fpMaxLeads, droppedSHAs))
	}
	if capped > 0 {
		gaps = append(gaps, fmt.Sprintf("force-push table: %d repositories had more than %d force-pushed heads; only the newest were kept", capped, fpMaxSHAsPerRepo))
	}
	return gaps, nil
}

// fpLead records an unknown repo of a queried owner as a candidate, scoped as
// the listing collectors scope that owner's repos. It is written as a child of
// its owner, one level below it like a listed repo, so --max-depth holds back
// the candidates of an owner it does not expand.
func fpLead(env *engine.Env, out *engine.Out, key string, rp *fpRepo, owner fpOwner) (int64, error) {
	data := map[string]any{"forcepush_lead": true}
	if owner.scope == ScopeCompany {
		data["scope"] = ScopeCompany
	}
	if owner.entity.ID == 0 {
		return out.Entity(KRepo, "github", key, rp.label, data)
	}
	oo := engine.NewOut(env, ForcePush{}.Name(), owner.entity)
	id, err := oo.Entity(KRepo, "github", key, rp.label, data)
	out.New += oo.New
	if err != nil {
		return 0, err
	}
	switch owner.scope {
	case ScopeCompany:
		if err := oo.Evidence(id, "owned_by", owner.entity.Key, owner.entity.Points, ""); err != nil {
			return 0, err
		}
	case ScopeEmployee:
		if err := setScope(env, oo, id, ScopeEmployee); err != nil {
			return 0, err
		}
		if err := oo.Evidence(id, "owned_by_employee_account", owner.entity.Key, 0, ""); err != nil {
			return 0, err
		}
	}
	return id, oo.Edge(owner.entity.ID, id, "owns")
}

// fpFile adds SHAs to a repo's forcepush_shas, newest first up to the cap,
// and re-queues its recovery when one is new. It reports whether the cap cut
// any. Only the forcepush job writes this key, so the read and the write need
// no lock. json_patch merges the map, so the write only adds.
func fpFile(env *engine.Env, id int64, shas map[string]int64) (bool, error) {
	cur, err := env.Store.Entity(id)
	if err != nil {
		return false, err
	}
	have, _ := cur.Data["forcepush_shas"].(map[string]any)
	var fresh []string
	for s := range shas {
		if have[s] == nil {
			fresh = append(fresh, s)
		}
	}
	if len(fresh) == 0 {
		return false, nil
	}
	sort.Slice(fresh, func(i, j int) bool {
		if shas[fresh[i]] != shas[fresh[j]] {
			return shas[fresh[i]] > shas[fresh[j]]
		}
		return fresh[i] < fresh[j]
	})
	room := max(fpMaxSHAsPerRepo-len(have), 0)
	capped := len(fresh) > room
	if capped {
		fresh = fresh[:room]
	}
	if len(fresh) == 0 {
		_, _, err := env.Store.UpsertEntity(cur.Kind, cur.Platform, cur.Key, "", map[string]any{"forcepush_capped": true}, cur.Depth)
		return capped, err
	}
	add := make(map[string]any, len(fresh))
	for _, s := range fresh {
		add[s] = shas[s]
	}
	data := map[string]any{"forcepush_shas": add}
	if capped {
		data["forcepush_capped"] = true
	}
	if _, _, err := env.Store.UpsertEntity(cur.Kind, cur.Platform, cur.Key, "", data, cur.Depth); err != nil {
		return capped, err
	}
	return capped, env.Store.ResetJobs(id, ForcePushRecover{}.Name())
}

// ForcePushRecover fetches a repo's force-pushed heads into its full mirror
// through the same path as the /activity recovery. It waits until code_mirror
// has decided the repo's fate, then either recovers or writes the gap.
type ForcePushRecover struct{}

func (ForcePushRecover) Name() string   { return "forcepush_recover" }
func (ForcePushRecover) Source() string { return fpSource }

func (ForcePushRecover) Accepts(env *engine.Env, e store.Entity) bool {
	if e.Kind != KRepo || e.Platform != "github" {
		return false
	}
	if m, _ := e.Data["forcepush_shas"].(map[string]any); len(m) == 0 {
		return false
	}
	switch str(e.Data, "mirror") {
	case "full", "authors":
		return true
	case "skipped":
		// code_mirror skipped by an operator limit (the mirror budget) runs
		// again on the next invocation. Recovering now would write a final
		// "not mirrored" and never look at the mirror that follows.
		st, _, err := env.Store.JobState(CodeMirror{}.Name(), e.ID)
		return err == nil && st != "skipped"
	}
	// Not mirrored yet: wait for code_mirror, unless it will never run.
	return str(e.Data, "artifact") != "" || e.Data["exists"] == false || !(CodeMirror{}).Accepts(env, e)
}

func (ForcePushRecover) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	subject := "repo:" + e.Platform + ":" + e.Key
	shas, some := fpRepoSHAs(e)
	n := len(shas)
	switch {
	case refuseArtifact(e) != nil:
		out.Gap(subject, fmt.Sprintf("force-push table: synthetic artifact repository has no remote, %d force-pushed heads not fetched", n))
		return nil
	case e.Data["exists"] == false:
		out.Gap(subject, fmt.Sprintf("force-push table: repository deleted or made private, %d force-pushed heads not recovered", n))
		return nil
	case str(e.Data, "mirror") == "authors":
		out.Gap(subject, fmt.Sprintf("force-push table: partial (authors) mirror, %d force-pushed heads not fetched (recovery needs a full mirror)", n))
		return nil
	case str(e.Data, "mirror") != "full" || str(e.Data, "mirror_path") == "":
		why := str(e.Data, "skip_reason")
		if why == "" {
			why = "scope " + RepoScope(e)
		}
		out.Gap(subject, fmt.Sprintf("force-push table: not mirrored (%s), %d force-pushed heads not checked", why, n))
		return nil
	}
	// The marker survives a crash or Ctrl-C between a fetch and the scanner
	// reset. The rerun then finds those commits already present and would
	// otherwise never queue them for a scan.
	interrupted := boolean(e.Data, "forcepush_recovering")
	if _, err := out.Entity(KRepo, e.Platform, e.Key, "", map[string]any{"forcepush_recovering": true}); err != nil {
		return err
	}
	dir := str(e.Data, "mirror_path")
	unlock := lockMirror(dir)
	res, err := recoverSHAs(ctx, env, e, dir, shas)
	kb := dirKB(dir)
	unlock()
	if err != nil {
		return err
	}
	if interrupted && res.Recovered == 0 {
		if err := env.Store.ResetJobs(e.ID, scanJobsFor(e)...); err != nil {
			return err
		}
	}
	if _, err := out.Entity(KRepo, e.Platform, e.Key, "", map[string]any{
		"forcepush_recovered": res.Recovered, "forcepush_unrecoverable": res.Gone,
		"forcepush_some_push": some, "disk_kb": kb, "forcepush_recovering": nil,
	}); err != nil {
		return err
	}
	if res.Gone > 0 {
		out.Gap(subject, fmt.Sprintf("force-push table: %d force-pushed heads are no longer served (purged or garbage collected)", res.Gone))
	}
	if res.Capped {
		out.Gap(subject, fmt.Sprintf("force-push table: checked the newest %d force-pushed heads only", maxRecoverSHAs))
	}
	return nil
}

// fpRepoSHAs returns a repo's filed SHAs newest first, and how many of them
// only show some push (after the cutoff or undated).
func fpRepoSHAs(e store.Entity) ([]string, int) {
	m, _ := e.Data["forcepush_shas"].(map[string]any)
	ts := make(map[string]float64, len(m))
	var out []string
	some := 0
	for s, v := range m {
		if !isRecoverableSHA(s) {
			continue
		}
		t, _ := v.(float64)
		ts[s] = t
		if t <= 0 || t >= fpCutoff {
			some++
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if ts[out[i]] != ts[out[j]] {
			return ts[out[i]] > ts[out[j]]
		}
		return out[i] < out[j]
	})
	return out, some
}

func init() {
	register(ForcePushPlan{}, ForcePush{}, ForcePushRecover{})
}
