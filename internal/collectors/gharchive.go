package collectors

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/bigquery"
	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/keys"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/store"
	"github.com/panterasbook29/secretMuncher/internal/weblink"
)

// GH Archive on BigQuery (ghdata SPEC part 2, bottomup SPEC part C, REVIEW
// C8). GH Archive keeps every public PushEvent, and until the payload trim of
// 2025-10-09 each one listed up to 20 commits with their author address. A
// query over one month table finds every commit authored with a seed-domain
// address, wherever it was pushed and whoever pushed it.
//
// Two collectors share the work:
//   - gharchive_plan creates one archive_slice per month of the window and
//     re-queues the slices that did not cover a seed domain added later.
//   - gharchive queries one month for the seed domains it has not covered yet
//     and feeds the rows to IngestArchiveRows.
//
// BigQuery bills the columns read, not the rows matched, so one query covers
// all seed domains at the price of one. Every query is priced by a dry run and
// held against MUNCHER_BQ_MAX_GB first (internal/bigquery). Its job is saved
// on the slice before the wait, so a rerun reads the same job again instead of
// paying twice.

const (
	arcSource   = "bigquery"
	arcKind     = "archive_slice"
	arcPlatform = "gharchive"

	// arcFirstMonth is the first month of the Events API schema. Older tables
	// hold the timeline schema, which this query cannot read.
	arcFirstMonth = "201501"
	// arcLastMonth is the last month with commit lists. The payload trim of
	// 2025-10-09 removed them.
	arcLastMonth = "202510"

	arcFromVar    = "MUNCHER_GHARCHIVE_FROM"
	arcToVar      = "MUNCHER_GHARCHIVE_TO"
	arcMaxRowsVar = "MUNCHER_GHARCHIVE_MAX_ROWS"

	featArcSeen    = "seen_in_gharchive"
	featArcAccount = "pushed_company_email_commits"
	featArcMatch   = "pushed_work_email_commits"
)

// Points of the pusher evidence (bottomup C.4.3, CONVENTIONS "Evidence and
// points"): a dominant pusher of an address is likely its owner, a minority
// pusher may be, and a login pushing many addresses is a maintainer or CI.
const (
	arcPtsDominantAccount = 5
	arcPtsOtherAccount    = 2
	arcMatchDominant      = 6
	arcMatchMinority      = 4
	arcSharedAddrs        = 5 // distinct seed addresses that make a login shared
)

// Caps. Variables so tests can lower them.
var (
	arcMaxPushes        = 50  // pushes kept per (address, repo, commit), as the SQL limits
	arcMaxRepoEvidence  = 20  // repos named in one address's evidence per slice
	arcMaxListedDomains = 200 // domains in one query's array parameter
)

// arcGetenv reads configuration. Tests replace it so a developer's own keys
// file never reaches a test.
var arcGetenv = keys.Get

// arcTune adjusts a new client. Tests shorten its waits.
var arcTune = func(*bigquery.Client) {}

// arcNow is the clock that bounds the window. Tests pin it.
var arcNow = time.Now

// arcMu serializes the read-compute-write of the cumulative per-address data
// (first and last push, pusher counters) across parallel slices, so the
// pusher evidence written last was computed from every slice's counters.
var arcMu sync.Mutex

// arcClient builds the BigQuery client. Without MUNCHER_BQ_PROJECT or
// credentials it fails before any request.
func arcClient() (*bigquery.Client, error) {
	project := strings.TrimSpace(arcGetenv("MUNCHER_BQ_PROJECT"))
	if project == "" {
		return nil, fmt.Errorf("%w: set MUNCHER_BQ_PROJECT (billing project) to read GH Archive", bigquery.ErrNotConfigured)
	}
	auth, err := bigquery.NewTokenSource(arcGetenv)
	if err != nil {
		return nil, err
	}
	c, err := bigquery.New(project, strings.TrimSpace(arcGetenv("MUNCHER_BQ_LOCATION")), auth)
	if err != nil {
		return nil, err
	}
	arcTune(c)
	return c, nil
}

// arcMonthRe is a YYYYMM month.
var arcMonthRe = regexp.MustCompile(`^(19|20)[0-9]{2}(0[1-9]|1[0-2])$`)

// arcIsSlice reports a GH Archive month slice. The force-push collectors use
// archive_slice entities too, under their own platform.
func arcIsSlice(e store.Entity) bool {
	return e.Kind == arcKind && e.Platform == arcPlatform && arcMonthRe.MatchString(e.Key)
}

// arcWindow returns the months to cover, newest first, and the gaps the
// bounds imply. A bound that is not YYYYMM, or a start after the end, is a
// configuration error.
func arcWindow(now time.Time) ([]string, []string, error) {
	from, err := arcBound(arcFromVar, "202210")
	if err != nil {
		return nil, nil, err
	}
	to, err := arcBound(arcToVar, arcLastMonth)
	if err != nil {
		return nil, nil, err
	}
	if from > to {
		return nil, nil, fmt.Errorf("%w: %s=%s is after %s=%s", engine.ErrNotConfigured, arcFromVar, from, arcToVar, to)
	}
	var gaps []string
	if from < arcFirstMonth {
		from = arcFirstMonth
	}
	if to > arcLastMonth {
		gaps = append(gaps, fmt.Sprintf("GH Archive months after %s not queried (%s=%s): pushes after 2025-10-08 carry no commit list", arcLastMonth, arcToVar, to))
		to = arcLastMonth
	}
	if cur := now.UTC().Format("200601"); to > cur {
		gaps = append(gaps, fmt.Sprintf("GH Archive months after %s not queried: they are in the future", cur))
		to = cur
	}
	if from > to {
		gaps = append(gaps, fmt.Sprintf("GH Archive window %s to %s is empty after clamping: no month queried", from, to))
		return nil, gaps, nil
	}
	var months []string
	for m := to; m >= from; m = arcPrevMonth(m) {
		months = append(months, m)
	}
	return months, gaps, nil
}

func arcBound(name, def string) (string, error) {
	v := strings.TrimSpace(arcGetenv(name))
	if v == "" {
		return def, nil
	}
	if !arcMonthRe.MatchString(v) {
		return "", fmt.Errorf("%w: %s=%q is not a YYYYMM month", engine.ErrNotConfigured, name, clipText(v, 20))
	}
	return v, nil
}

// arcPrevMonth returns the month before a valid YYYYMM.
func arcPrevMonth(m string) string {
	y, _ := strconv.Atoi(m[:4])
	mo, _ := strconv.Atoi(m[4:])
	if mo == 1 {
		y, mo = y-1, 12
	} else {
		mo--
	}
	return fmt.Sprintf("%04d%02d", y, mo)
}

// arcDomains returns the seed domains a query may carry, sorted, and those it
// may not. Domains are parameters, so this guards data quality, not the SQL.
func arcDomains(env *engine.Env) (ok, bad []string) {
	for _, d := range env.Run.Config.SeedDomains() {
		if bigquery.ValidDomain(d) {
			ok = append(ok, d)
		} else {
			bad = append(bad, d)
		}
	}
	sort.Strings(ok)
	sort.Strings(bad)
	return ok, bad
}

// arcDone returns the domains a slice's finished queries covered.
func arcDone(slice store.Entity) map[string]any {
	m, _ := slice.Data["domains_done"].(map[string]any)
	return m
}

// arcMissing returns the valid seed domains a slice has not covered.
func arcMissing(env *engine.Env, slice store.Entity) []string {
	ok, _ := arcDomains(env)
	done := arcDone(slice)
	var out []string
	for _, d := range ok {
		if done[d] == nil {
			out = append(out, d)
		}
	}
	return out
}

// GHArchivePlan creates the month slices and re-queues the slices that did not
// cover every seed domain. It sends no request.
type GHArchivePlan struct{}

func (GHArchivePlan) Name() string   { return "gharchive_plan" }
func (GHArchivePlan) Source() string { return arcSource }

// Accepts the company (to plan the window) and each seed domain (a domain
// added later is a new entity, so its job re-queues the old slices).
func (GHArchivePlan) Accepts(_ *engine.Env, e store.Entity) bool {
	return e.Kind == KCompany || (e.Kind == KDomain && isSeed(e) && e.Depth == 0)
}

func (GHArchivePlan) Run(_ context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	if e.Kind == KCompany {
		if err := arcPlanWindow(env, e, out); err != nil {
			return err
		}
	}
	return arcRequeue(env)
}

// arcPlanWindow checks the configuration and creates the slices.
func arcPlanWindow(env *engine.Env, e store.Entity, out *engine.Out) error {
	if _, err := arcClient(); err != nil {
		return err
	}
	if _, err := bigquery.BudgetFromEnv(env.Store, arcGetenv); err != nil {
		return err
	}
	months, gaps, err := arcWindow(arcNow())
	if err != nil {
		return err
	}
	subject := e.Kind + ":" + e.Platform + ":" + e.Key
	gaps = append(gaps,
		"GH Archive before 2015 not read (timeline schema)",
		"GH Archive has no commit lists for pushes after 2025-10-08: later commits rely on commit search",
	)
	if _, bad := arcDomains(env); len(bad) > 0 {
		gaps = append(gaps, fmt.Sprintf("GH Archive: %d seed domains are not plain domain names and are never queried: %s", len(bad), strings.Join(bad, ", ")))
	}
	for _, g := range gaps {
		out.Gap(subject, g)
	}
	// Newest first: entity ids follow creation, so equal-score slices run
	// newest first, and newer months hold current employees.
	for _, m := range months {
		data := map[string]any{"table": "githubarchive.month." + m}
		if _, err := out.EntityAt(arcKind, arcPlatform, m, "GH Archive "+m, data, 1); err != nil {
			return err
		}
	}
	env.Log.Info("gharchive plan", "months", len(months))
	return nil
}

// arcRequeue resets the gharchive job of every slice that has not covered a
// current seed domain. Only the missing domains are queried then.
func arcRequeue(env *engine.Env) error {
	slices, err := env.Store.Entities(arcKind)
	if err != nil {
		return err
	}
	for _, s := range slices {
		if !arcIsSlice(s) || len(arcDone(s)) == 0 || len(arcMissing(env, s)) == 0 {
			continue
		}
		if err := env.Store.ResetJobs(s.ID, GHArchive{}.Name()); err != nil {
			return err
		}
	}
	return nil
}

// GHArchive queries one GH Archive month for the seed domains it has not
// covered yet and ingests the rows.
type GHArchive struct{}

func (GHArchive) Name() string   { return "gharchive" }
func (GHArchive) Source() string { return arcSource }

func (GHArchive) Accepts(_ *engine.Env, e store.Entity) bool { return arcIsSlice(e) }

// arcPending is the query in flight: its domains and its BigQuery job. It is
// stored as a JSON string, so a save replaces it whole (json_patch would merge
// a stored job_id into a job that dropped it).
type arcPending struct {
	Domains []string     `json:"domains"`
	Job     bigquery.Job `json:"job"`
}

// arcMaxBatches bounds the queries of one job: a stored query, then one for
// the domains still missing, then one retry after a stale stored job.
const arcMaxBatches = 3

func (GHArchive) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	if !arcIsSlice(e) {
		return fmt.Errorf("gharchive: %s:%s:%s is not a GH Archive month slice", e.Kind, e.Platform, clipKey(e.Key))
	}
	subject := e.Kind + ":" + e.Platform + ":" + e.Key
	// The engine clears this job's gaps whenever it starts, and a new seed
	// domain starts it again for that domain only. The gaps of earlier
	// queries are kept on the slice and written again here.
	if err := arcReplayGaps(env, e.ID, out, subject); err != nil {
		return err
	}
	c, err := arcClient()
	if err != nil {
		return err
	}
	b, err := bigquery.BudgetFromEnv(env.Store, arcGetenv)
	if err != nil {
		return err
	}
	for i := 0; i < arcMaxBatches; i++ {
		slice, err := env.Store.Entity(e.ID)
		if err != nil {
			return err
		}
		domains, prev, err := arcNextBatch(env, slice, out, subject)
		if err != nil || len(domains) == 0 {
			return err
		}
		if err := arcRunBatch(ctx, c, b, env, slice, out, domains, prev); err != nil {
			return err
		}
	}
	slice, err := env.Store.Entity(e.ID)
	if err != nil {
		return err
	}
	if m := arcMissing(env, slice); len(m) > 0 {
		return fmt.Errorf("gharchive %s: %d seed domains still not covered after %d queries", e.Key, len(m), arcMaxBatches)
	}
	return nil
}

// arcNextBatch returns the domains of the next query: a stored query that did
// not finish comes first, with its domains and job unchanged, so it is
// resumed rather than paid for again.
func arcNextBatch(env *engine.Env, slice store.Entity, out *engine.Out, subject string) ([]string, *bigquery.Job, error) {
	if p := str(slice.Data, "pending"); p != "" {
		var pend arcPending
		if json.Unmarshal([]byte(p), &pend) == nil && len(pend.Domains) > 0 && arcValidDomains(pend.Domains) {
			var prev *bigquery.Job
			if pend.Job.JobID != "" || pend.Job.RequestID != "" {
				prev = &pend.Job
			}
			return pend.Domains, prev, nil
		}
		out.Gap(subject, "stored GH Archive query state was unreadable and was dropped")
		if err := arcSave(env, slice, map[string]any{"pending": nil}); err != nil {
			return nil, nil, err
		}
	}
	missing := arcMissing(env, slice)
	if len(missing) > arcMaxListedDomains {
		missing = missing[:arcMaxListedDomains]
	}
	return missing, nil, nil
}

func arcValidDomains(ds []string) bool {
	for _, d := range ds {
		if !bigquery.ValidDomain(d) {
			return false
		}
	}
	return true
}

func arcSave(env *engine.Env, slice store.Entity, data map[string]any) error {
	_, _, err := env.Store.UpsertEntity(slice.Kind, slice.Platform, slice.Key, "", data, slice.Depth)
	return err
}

// arcReplayGaps writes the stored gaps of earlier queries again.
func arcReplayGaps(env *engine.Env, id int64, out *engine.Out, subject string) error {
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

// arcQuery is the one statement this collector runs (REVIEW C8). The month
// is a validated literal, because only a constant _TABLE_SUFFIX prunes the
// wildcard. The domains are an array parameter and never touch the SQL text.
// Grouping by (address, repo, commit) with every push kept as a struct gives
// the pusher counts the dominant-pusher rule needs.
func arcQuery(month string, domains []string) (bigquery.Query, error) {
	if month < arcFirstMonth || !arcMonthRe.MatchString(month) {
		return bigquery.Query{}, fmt.Errorf("gharchive: month %q is outside the Events API schema", clipText(month, 20))
	}
	suffix, err := bigquery.MonthSuffix(month)
	if err != nil {
		return bigquery.Query{}, err
	}
	table, err := bigquery.TableRef("githubarchive", "month", "*")
	if err != nil {
		return bigquery.Query{}, err
	}
	if len(domains) == 0 {
		return bigquery.Query{}, errors.New("gharchive: a query needs at least one domain")
	}
	const email = "LOWER(JSON_VALUE(c, '$.author.email'))"
	sql := "SELECT " + email + " AS email,\n" +
		"  ANY_VALUE(JSON_VALUE(c, '$.author.name')) AS author_name,\n" +
		"  repo.name AS repo,\n" +
		"  LOWER(JSON_VALUE(c, '$.sha')) AS sha,\n" +
		"  ARRAY_AGG(STRUCT(actor.login AS actor, created_at AS pushed_at, JSON_VALUE(c, '$.distinct') AS dist,\n" +
		"    SAFE_CAST(JSON_VALUE(payload, '$.size') AS INT64) AS push_size,\n" +
		"    ARRAY_LENGTH(JSON_EXTRACT_ARRAY(payload, '$.commits')) AS listed)\n" +
		"    ORDER BY created_at LIMIT " + strconv.Itoa(arcMaxPushes) + ") AS pushes\n" +
		"FROM " + table + ", UNNEST(JSON_EXTRACT_ARRAY(payload, '$.commits')) AS c\n" +
		"WHERE _TABLE_SUFFIX = " + suffix + "\n" +
		"  AND type = 'PushEvent'\n" +
		"  AND EXISTS (SELECT 1 FROM UNNEST(@domains) AS d WHERE STRPOS(LOWER(payload), d) > 0)\n" +
		"  AND EXISTS (SELECT 1 FROM UNNEST(@domains) AS d\n" +
		"    WHERE ENDS_WITH(" + email + ", CONCAT('@', d)) OR ENDS_WITH(" + email + ", CONCAT('.', d)))\n" +
		"GROUP BY 1, 3, 4"
	return bigquery.Query{SQL: sql, Params: []bigquery.Param{bigquery.StringArrayParam("domains", domains)}}, nil
}

// errArcRowCap stops reading pages once the row cap was reached.
var errArcRowCap = errors.New("gharchive row cap reached")

// arcRunBatch runs (or resumes) the query for domains and ingests its rows.
func arcRunBatch(ctx context.Context, c *bigquery.Client, b *bigquery.Budget, env *engine.Env, slice store.Entity,
	out *engine.Out, domains []string, prev *bigquery.Job) error {
	subject := slice.Kind + ":" + slice.Platform + ":" + slice.Key
	q, err := arcQuery(slice.Key, domains)
	if err != nil {
		return err
	}
	save := func(j bigquery.Job) error {
		js, err := json.Marshal(arcPending{Domains: domains, Job: j})
		if err != nil {
			return err
		}
		return arcSave(env, slice, map[string]any{"pending": string(js)})
	}
	maxRows := arcMaxRows()
	var rows []GHArchiveRow
	bad, read := 0, 0
	page := func(rs []bigquery.Row) error {
		for _, r := range rs {
			if read >= maxRows {
				return errArcRowCap
			}
			read++
			row, err := ParseGHArchiveRow(r)
			if err != nil {
				bad++
				continue
			}
			rows = append(rows, row)
		}
		return nil
	}
	job, err := c.Run(ctx, q, b, prev, save, page)
	var be *bigquery.BudgetError
	switch {
	case errors.As(err, &be):
		return arcBudgetGap(env, out, slice, be, err)
	case errors.Is(err, bigquery.ErrJobMismatch):
		// Stored by an older query text: it cannot be resumed. Its bytes stay
		// counted, and the next pass starts a new job.
		out.Gap(subject, "a stored GH Archive job was for a different query and was dropped")
		return arcSave(env, slice, map[string]any{"pending": nil})
	case err != nil && !errors.Is(err, errArcRowCap):
		return fmt.Errorf("GH Archive %s for %d domains: %w", slice.Key, len(domains), err)
	}
	var gaps []string
	if errors.Is(err, errArcRowCap) {
		gaps = append(gaps, fmt.Sprintf("GH Archive %s: read the first %d rows only (%s), the rest of the paid result was not ingested", slice.Key, maxRows, arcMaxRowsVar))
	}
	if bad > 0 {
		gaps = append(gaps, fmt.Sprintf("GH Archive %s: %d rows with an unusable address, repository name or commit SHA were ignored", slice.Key, bad))
	}
	res, err := IngestArchiveRows(env, out, slice, rows)
	if err != nil {
		return err
	}
	return arcFinish(env, slice, out, domains, job, read, append(gaps, res.Gaps...))
}

// arcFinish records the covered domains and the gaps, and drops the job.
func arcFinish(env *engine.Env, slice store.Entity, out *engine.Out, domains []string, job bigquery.Job, rows int, gaps []string) error {
	subject := slice.Kind + ":" + slice.Platform + ":" + slice.Key
	done, gapSet := map[string]any{}, map[string]any{}
	for _, d := range domains {
		done[d] = true
	}
	// Gaps stored by an earlier query were written again when the job started.
	had, _ := slice.Data["gaps"].(map[string]any)
	for _, g := range gaps {
		if had[g] == nil && gapSet[g] == nil {
			out.Gap(subject, g)
		}
		gapSet[g] = true
	}
	data := map[string]any{"pending": nil, "domains_done": done, "est_bytes": job.Estimate, "billed_bytes": job.Billed}
	prev, _ := slice.Data["rows"].(float64)
	data["rows"] = int(prev) + rows
	if len(gapSet) > 0 {
		data["gaps"] = gapSet
	}
	env.Log.Info("gharchive", "month", slice.Key, "domains", len(domains), "rows", rows)
	return arcSave(env, slice, data)
}

func arcMaxRows() int {
	if n, err := strconv.Atoi(strings.TrimSpace(arcGetenv(arcMaxRowsVar))); err == nil && n > 0 {
		return n
	}
	return 20000
}

// arcBudgetGap records a month the byte budget could not cover, with its
// dry-run price, the variable to raise and every month still unread, then
// returns the refusal so the engine skips the job until the budget allows it.
func arcBudgetGap(env *engine.Env, out *engine.Out, slice store.Entity, be *bigquery.BudgetError, err error) error {
	left, lerr := arcMonthsLeft(env)
	if lerr != nil {
		return errors.Join(err, lerr)
	}
	list := strings.Join(left, ", ")
	if len(left) > 12 {
		list = strings.Join(left[:12], ", ") + fmt.Sprintf(" and %d more", len(left)-12)
	}
	out.Gap(slice.Kind+":"+slice.Platform+":"+slice.Key, fmt.Sprintf(
		"GH Archive %s not read: the dry run prices it at %s, over the byte budget (raise %s, now %s, to read it). %d months left unread: %s",
		slice.Key, arcGiB(be.Estimate), be.Var, arcGiB(be.Cap), len(left), list))
	return err
}

// arcMonthsLeft lists the slices whose query has not finished, newest first.
func arcMonthsLeft(env *engine.Env) ([]string, error) {
	slices, err := env.Store.Entities(arcKind)
	if err != nil {
		return nil, err
	}
	var left []string
	for _, s := range slices {
		if !arcIsSlice(s) {
			continue
		}
		st, _, err := env.Store.JobState(GHArchive{}.Name(), s.ID)
		if err != nil {
			return nil, err
		}
		if st != "done" {
			left = append(left, s.Key)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(left)))
	return left, nil
}

func arcGiB(n int64) string {
	return fmt.Sprintf("%.1f GiB", float64(n)/float64(bigquery.GiB))
}

// GHArchivePush is one push event that carried a commit.
type GHArchivePush struct {
	Actor    string    // pusher login, lower case
	At       time.Time // event time, UTC
	Distinct bool      // false only when the payload said the commit was pushed before
	Size     int64     // commits in the push, 0 when unknown
	Listed   int64     // commits the payload listed, 0 when unknown
}

// truncated reports a push whose commit list was cut (the payload lists at
// most 20 commits).
func (p GHArchivePush) truncated() bool {
	if p.Listed > 0 {
		return p.Size > p.Listed
	}
	return p.Size > 20
}

// GHArchiveRow is one (address, repo, commit) of the query, with its pushes in
// time order.
type GHArchiveRow struct {
	Email  string // lower case as the archive holds it, local part maybe hashed
	Name   string // author name
	Repo   string // owner/name as the archive spells it at push time
	SHA    string
	Pushes []GHArchivePush
}

// RepoKey is the repo entity key (lower case).
func (r GHArchiveRow) RepoKey() string { return strings.ToLower(r.Repo) }

var (
	errArcBadRepo = errors.New("not a GitHub owner and repository name")
	errArcBadSHA  = errors.New("not a 40 hex commit SHA")
	errArcBadAddr = errors.New("not an address")
)

// ParseGHArchiveRow checks one decoded row. GH Archive is third-party data, so
// every field is validated before it names an entity.
func ParseGHArchiveRow(r bigquery.Row) (GHArchiveRow, error) {
	email := strings.ToLower(strings.TrimSpace(fpString(r["email"])))
	if len(email) > 320 || strings.Count(email, "@") != 1 {
		return GHArchiveRow{}, errArcBadAddr
	}
	repo := strings.TrimSpace(fpString(r["repo"]))
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || !fpLoginRe.MatchString(strings.ToLower(owner)) || !fpRepoNameRe.MatchString(name) || name == "." || name == ".." {
		return GHArchiveRow{}, errArcBadRepo
	}
	sha := strings.ToLower(strings.TrimSpace(fpString(r["sha"])))
	if !isRecoverableSHA(sha) {
		return GHArchiveRow{}, errArcBadSHA
	}
	row := GHArchiveRow{Email: email, Name: clipText(strings.TrimSpace(fpString(r["author_name"])), 200), Repo: repo, SHA: sha}
	list, _ := r["pushes"].([]any)
	for _, v := range list {
		if len(row.Pushes) >= arcMaxPushes {
			break
		}
		p, ok := arcParsePush(v)
		if ok {
			row.Pushes = append(row.Pushes, p)
		}
	}
	sort.SliceStable(row.Pushes, func(i, j int) bool { return row.Pushes[i].At.Before(row.Pushes[j].At) })
	return row, nil
}

// arcParsePush reads one pushes struct. A push without a time cannot be
// ordered, so it is dropped.
func arcParsePush(v any) (GHArchivePush, bool) {
	m, ok := v.(bigquery.Row)
	if !ok {
		return GHArchivePush{}, false
	}
	at, ok := m["pushed_at"].(time.Time)
	if !ok || at.IsZero() {
		return GHArchivePush{}, false
	}
	p := GHArchivePush{Actor: strings.ToLower(strings.TrimSpace(fpString(m["actor"]))), At: at.UTC(), Distinct: true}
	switch d := m["dist"].(type) {
	case bool:
		p.Distinct = d
	case string:
		p.Distinct = !strings.EqualFold(strings.TrimSpace(d), "false")
	}
	p.Size, _ = m["push_size"].(int64)
	p.Listed, _ = m["listed"].(int64)
	if p.Size < 0 {
		p.Size = 0
	}
	if p.Listed < 0 {
		p.Listed = 0
	}
	if len(p.Actor) > 100 {
		p.Actor = p.Actor[:100]
	}
	return p, true
}

// arcHex40 is a hashed local part (sha1 hex of the local part as written).
var arcHex40 = regexp.MustCompile(`^[0-9a-f]{40}$`)

// arcHashIndex maps sha1(local)@host to a known address on a seed domain.
// GH Archive's loader hashes the local part as written, case kept, so each
// known address is indexed under its common spellings. The source says the
// hashing still runs, the raw files have been plain since 2022: both forms
// are handled (ghdata 2.2, UNVERIFIED in BigQuery).
type arcHashIndex map[string]string

func newArcHashIndex(env *engine.Env) (arcHashIndex, error) {
	emails, err := env.Store.Entities(KEmail)
	if err != nil {
		return nil, err
	}
	idx := arcHashIndex{}
	for _, e := range emails {
		local, host, ok := strings.Cut(e.Key, "@")
		if !ok || local == "" || !env.Run.Config.IsSeedDomain(host) {
			continue
		}
		for _, v := range arcCaseVariants(local) {
			sum := sha1.Sum([]byte(v))
			idx[hex.EncodeToString(sum[:])+"@"+host] = e.Key
		}
	}
	return idx, nil
}

// arcCaseVariants are the spellings a lower-case local part was likely
// committed with: as stored, capitalized, each dotted or dashed part
// capitalized, and upper case.
func arcCaseVariants(local string) []string {
	title := func(s string) string {
		if s == "" {
			return s
		}
		return strings.ToUpper(s[:1]) + s[1:]
	}
	// Each part is capitalized in place. Replacing part strings instead would
	// hit an earlier part that contains a later one ("ba.a").
	b := []byte(local)
	for i := range b {
		if (i == 0 || b[i-1] == '.' || b[i-1] == '-' || b[i-1] == '_') && b[i] >= 'a' && b[i] <= 'z' {
			b[i] -= 'a' - 'A'
		}
	}
	tp := string(b)
	seen := map[string]bool{}
	var out []string
	for _, v := range []string{local, title(local), tp, strings.ToUpper(local)} {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// arcAddr is everything one company address did in a slice.
type arcAddr struct {
	addr   string
	hashed bool // resolved from a hashed local part
	names  map[string]int
	repos  map[string]*arcRepo
	first  time.Time
	last   time.Time
	rows   int
}

// arcRepo is one address's commits in one repo.
type arcRepo struct {
	label     string
	shas      map[string]bool
	origin    bool // holds the first push of one of them
	distinct  bool // that first push said the commit was new
	truncated bool // a push of them listed only part of its commits
}

// arcOrigin is the first push of a commit anywhere in the slice.
type arcOrigin struct {
	repo string
	push GHArchivePush
	ok   bool
}

// arcIngest is one call of IngestArchiveRows.
type arcIngest struct {
	env      *engine.Env
	out      *engine.Out
	slice    store.Entity
	subject  string
	idx      arcHashIndex
	addrs    map[string]*arcAddr
	origins  map[string]arcOrigin
	repoIDs  map[string]int64
	unhashed map[string]map[string]bool // seed domain -> hashed locals not resolved
	foreign  int                        // rows outside the seed domains
	bots     int                        // rows authored by automation
	trunc    map[string]bool            // pushes (repo and time) with a cut commit list
	copies   int                        // commits seen only as copies in unknown repos
	notNew   int                        // repos seen only through distinct=false pushes
	deferred int                        // addresses left without a person by the people budget
	people   int
	gaps     []string
}

// GHArchiveResult is what IngestArchiveRows did, with the gaps to record.
type GHArchiveResult struct {
	Rows      int
	Addresses int
	People    int
	Repos     int
	Gaps      []string
}

// IngestArchiveRows writes the rows of one slice to the graph (bottomup C.4).
// Only real seed-domain addresses create people, anchored at
// engine.AnchorDepth. The repos they authored in become work-email repos
// through allowAuthor. The account that first pushed each commit gets pusher
// evidence, tied to the address's person only when it is not a bot and not a
// login that pushed many company addresses. A hashed local part is resolved
// against the known addresses. One that matches none is counted in a gap and
// creates nothing.
func IngestArchiveRows(env *engine.Env, out *engine.Out, slice store.Entity, rows []GHArchiveRow) (GHArchiveResult, error) {
	in := &arcIngest{env: env, out: out, slice: slice, subject: slice.Kind + ":" + slice.Platform + ":" + slice.Key,
		addrs: map[string]*arcAddr{}, origins: map[string]arcOrigin{}, repoIDs: map[string]int64{},
		unhashed: map[string]map[string]bool{}, trunc: map[string]bool{}}
	for _, r := range rows {
		if err := in.add(r); err != nil {
			return GHArchiveResult{}, err
		}
	}
	in.markOrigins()
	addrs := in.sorted()
	reals := make([]*arcAddr, 0, len(addrs))
	for _, a := range addrs {
		isReal, err := in.emitAddress(a)
		if err != nil {
			return GHArchiveResult{}, err
		}
		if isReal {
			reals = append(reals, a)
		}
	}
	for _, a := range reals {
		if err := in.emitRepos(a); err != nil {
			return GHArchiveResult{}, err
		}
	}
	if err := in.emitPushers(reals); err != nil {
		return GHArchiveResult{}, err
	}
	in.summaryGaps()
	return GHArchiveResult{Rows: len(rows), Addresses: len(addrs), People: in.people, Repos: len(in.repoIDs), Gaps: in.gaps}, nil
}

// resolve turns an archive address into a company address: plain, or a
// hashed local part matched against a known address. ok is false for a row
// outside the seed domains or a hash nobody matches.
func (in *arcIngest) resolve(raw string) (addr string, hashed, ok bool, err error) {
	local, host, found := strings.Cut(raw, "@")
	if !found || !in.env.Run.Config.IsSeedDomain(strings.TrimSuffix(host, ".")) {
		in.foreign++
		return "", false, false, nil
	}
	if arcHex40.MatchString(local) {
		if a, ok := normGitAddr(raw); ok {
			if id, err := in.env.Store.Lookup(KEmail, "", a); err != nil || id != 0 {
				return a, false, err == nil, err
			}
		}
		if in.idx == nil {
			if in.idx, err = newArcHashIndex(in.env); err != nil {
				return "", false, false, err
			}
		}
		h := strings.TrimSuffix(host, ".")
		if !bigquery.ValidDomain(h) {
			// Not a host name: archive text that must not reach a gap.
			in.foreign++
			return "", false, false, nil
		}
		if a := in.idx[local+"@"+h]; a != "" {
			return a, true, true, nil
		}
		// Counted per seed domain, so hashes spread over many subdomains
		// give one gap each, not one per host.
		d := names.Registrable(h)
		if in.unhashed[d] == nil {
			in.unhashed[d] = map[string]bool{}
		}
		in.unhashed[d][local] = true
		return "", false, false, nil
	}
	a, ok := normGitAddr(raw)
	if !ok {
		in.foreign++
		return "", false, false, nil
	}
	return a, false, in.env.Run.Config.IsSeedDomain(hostOf(a)), nil
}

func (in *arcIngest) add(r GHArchiveRow) error {
	addr, hashed, ok, err := in.resolve(r.Email)
	if err != nil || !ok {
		return err
	}
	if people.IsBot(r.Name, addr) {
		in.bots++
		return nil
	}
	a := in.addrs[addr]
	if a == nil {
		a = &arcAddr{addr: addr, names: map[string]int{}, repos: map[string]*arcRepo{}}
		in.addrs[addr] = a
	}
	a.hashed = a.hashed || hashed
	a.rows++
	if r.Name != "" {
		a.names[r.Name]++
	}
	key := r.RepoKey()
	rp := a.repos[key]
	if rp == nil {
		rp = &arcRepo{label: r.Repo, shas: map[string]bool{}}
		a.repos[key] = rp
	}
	rp.shas[r.SHA] = true
	for _, p := range r.Pushes {
		if p.truncated() {
			rp.truncated = true
			in.trunc[key+"@"+p.At.Format(time.RFC3339Nano)] = true
		}
		if a.first.IsZero() || p.At.Before(a.first) {
			a.first = p.At
		}
		if p.At.After(a.last) {
			a.last = p.At
		}
		o := in.origins[r.SHA]
		if !o.ok || p.At.Before(o.push.At) || (p.At.Equal(o.push.At) && key < o.repo) {
			in.origins[r.SHA] = arcOrigin{repo: key, push: p, ok: true}
		}
	}
	return nil
}

// markOrigins flags, for every address and repo, whether the repo holds the
// first push of one of the address's commits. A later push of the same
// commit into another repo (a fork sync, a mirror) is a copy: it does not
// create the repo and its pusher gets nothing. A commit seen with no push
// data counts as its own origin.
func (in *arcIngest) markOrigins() {
	for _, a := range in.addrs {
		for key, rp := range a.repos {
			for sha := range rp.shas {
				o := in.origins[sha]
				if !o.ok {
					rp.origin, rp.distinct = true, true
					continue
				}
				if o.repo == key {
					rp.origin = true
					rp.distinct = rp.distinct || o.push.Distinct
				}
			}
		}
	}
}

// sorted returns the addresses, the most active first, so a people budget
// keeps the real working identities.
func (in *arcIngest) sorted() []*arcAddr {
	out := make([]*arcAddr, 0, len(in.addrs))
	for _, a := range in.addrs {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].rows != out[j].rows {
			return out[i].rows > out[j].rows
		}
		return out[i].addr < out[j].addr
	})
	return out
}

// firstCommitURL is the evidence URL of an address: one of its commits.
func (in *arcIngest) firstCommitURL(a *arcAddr) string {
	for _, key := range arcSortedKeys(a.repos) {
		rp := a.repos[key]
		shas := sortedSet(rp.shas)
		if len(shas) > 0 {
			return arcCommitURL(key, rp.label, shas[0])
		}
	}
	return ""
}

// arcCommitURL is the web page of a GitHub commit, "" when weblink has none.
func arcCommitURL(key, label, sha string) string {
	u, _ := weblink.Commit(store.Entity{Kind: KRepo, Platform: "github", Key: key, Label: label}, sha)
	return u
}

func arcSortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// emitAddress writes one address and its person. It reports whether the
// address is a real one, whose repos and pushers are processed next.
func (in *arcIngest) emitAddress(a *arcAddr) (bool, error) {
	role, machine := seedKind(a.addr)
	data := map[string]any{}
	switch {
	case role:
		data["role_address"] = true
		return false, in.zeroPoint(a, data, "")
	case machine:
		data["internal_domain"] = true
		host := hostOf(a.addr)
		if host == names.Registrable(host) {
			host = ""
		}
		return false, in.zeroPoint(a, data, host)
	}
	eid, err := in.env.Store.Lookup(KEmail, "", a.addr)
	if err != nil {
		return false, fmt.Errorf("lookup %s: %w", clipKey(a.addr), err)
	}
	if eid == 0 {
		data["found_by"] = "gharchive"
	} else if cur, err := in.env.Store.Entity(eid); err == nil && boolean(cur.Data, "generated") {
		// A guessed address that committed is a real address now.
		data["generated"], data["confirmed_by"] = false, "gharchive"
	}
	nm := bestName(a.names)
	n, ok := people.ParseName(nm)
	pid, err := in.owner(a.addr, n, ok && !people.IsPlaceholderName(nm))
	if err != nil {
		return false, err
	}
	if eid, err = linkEmailAt(in.out, pid, a.addr, data, engine.AnchorDepth); err != nil {
		return false, err
	}
	if err := in.mergeAddrData(a, engine.AnchorDepth); err != nil {
		return false, err
	}
	src := in.firstCommitURL(a)
	if pid != 0 {
		if err := in.out.Evidence(pid, featCommitAddress, a.addr, PtsCommitCompanyEmail, src); err != nil {
			return false, err
		}
	}
	if err := in.out.Evidence(eid, featArcSeen, "gharchive", PtsAddressSeen, src); err != nil {
		return false, err
	}
	repoKeys := arcSortedKeys(a.repos)
	if len(repoKeys) > arcMaxRepoEvidence {
		repoKeys = repoKeys[:arcMaxRepoEvidence]
	}
	for _, k := range repoKeys {
		if err := in.out.Evidence(eid, featCommitAddress, "gharchive:"+k, PtsCommitCompanyEmail, src); err != nil {
			return false, err
		}
	}
	return true, nil
}

// owner returns the person behind addr, creating one under the run-wide
// MUNCHER_BOTTOMUP_MAX_PEOPLE budget that git_identities also draws on. Over
// that budget the address is still recorded, without a person, and counted
// in a gap: the rows were paid for, so the ingest goes on.
func (in *arcIngest) owner(addr string, n people.Name, create bool) (int64, error) {
	em := &identityEmitter{env: in.env, out: in.out, maxPpl: int64(envInt(maxPeopleVar, 300))}
	had, err := personForEmail(in.env, addr)
	if err != nil {
		return 0, err
	}
	pid, err := em.owner(addr, n, create)
	if errors.Is(err, errPeopleBudget) {
		in.deferred++
		return 0, nil
	}
	if err == nil && had == 0 && pid != 0 {
		in.people++
	}
	return pid, err
}

// mergeAddrData merges this slice's activity into the address's cumulative
// gharchive data (first and last push, per-month counts). The read and the
// write happen under arcMu, so a parallel slice cannot overwrite an earlier
// first push or a later last push. depth is the one the address was written
// at (see entityAt).
func (in *arcIngest) mergeAddrData(a *arcAddr, depth int) error {
	gh := map[string]any{"months": map[string]any{in.slice.Key: map[string]any{"commits": a.rows, "repos": len(a.repos)}}}
	if a.hashed {
		gh["hashed_match"] = true
	}
	arcMu.Lock()
	defer arcMu.Unlock()
	var cur map[string]any
	if id, err := in.env.Store.Lookup(KEmail, "", a.addr); err != nil {
		return err
	} else if id != 0 {
		e, err := in.env.Store.Entity(id)
		if err != nil {
			return err
		}
		cur, _ = e.Data["gharchive"].(map[string]any)
	}
	if !a.first.IsZero() {
		first, last := a.first.Format(time.RFC3339), a.last.Format(time.RFC3339)
		if f, _ := cur["first"].(string); f != "" && f < first {
			first = f
		}
		if l, _ := cur["last"].(string); l > last {
			last = l
		}
		gh["first"], gh["last"] = first, last
	}
	_, err := entityAt(in.out, KEmail, "", a.addr, "", map[string]any{"gharchive": gh}, depth)
	return err
}

// zeroPoint records a role or machine address: an email worth nothing, and
// for a machine on a seed subdomain the host as a lead.
func (in *arcIngest) zeroPoint(a *arcAddr, data map[string]any, host string) error {
	eid, err := linkEmailAt(in.out, 0, a.addr, data, 0)
	if err != nil {
		return err
	}
	if err := in.mergeAddrData(a, 0); err != nil {
		return err
	}
	src := in.firstCommitURL(a)
	if err := in.out.Evidence(eid, featArcSeen, "gharchive", 0, src); err != nil {
		return err
	}
	if host == "" {
		return nil
	}
	hid, err := in.out.Entity(KHost, "", host, host, map[string]any{"internal": true, "lead": true})
	if err != nil {
		return err
	}
	return in.out.Evidence(hid, featInternalInGit, a.addr, 0, src)
}

// emitRepos makes the address an allowed author of every repo it committed
// to. A repo not yet known is created only from a first push the payload
// called new: a distinct=false push or a copy of a commit first pushed
// elsewhere proves the commit, not a repo worth mirroring.
func (in *arcIngest) emitRepos(a *arcAddr) error {
	for _, key := range arcSortedKeys(a.repos) {
		rp := a.repos[key]
		shas := sortedSet(rp.shas)
		id, err := in.env.Store.Lookup(KRepo, "github", key)
		if err != nil {
			return err
		}
		if id == 0 {
			switch {
			case !rp.origin:
				in.copies += len(shas)
				continue
			case !rp.distinct:
				in.notNew++
				continue
			}
			data := map[string]any{"gharchive_months": map[string]any{in.slice.Key: true}}
			if id, err = addWorkCommits(in.env, in.out, rp.label, data); err != nil {
				return err
			}
		}
		if rp.truncated {
			// The commit list is incomplete, so code_mirror must not skip the
			// repo as a copy of another on the strength of these SHAs.
			if _, err := in.out.Entity(KRepo, "github", key, "", map[string]any{"work_shas_capped": true}); err != nil {
				return err
			}
		}
		u := arcCommitURL(key, rp.label, shas[0])
		if err := allowAuthor(in.env, in.out, id, a.addr, shas, "employee_commit_with_company_email", u); err != nil {
			return err
		}
		if err := setScope(in.env, in.out, id, ScopeWorkEmail); err != nil {
			return err
		}
		in.repoIDs[key] = id
	}
	return nil
}

// arcBotLogin reports a pusher that is automation, a merge queue or GitHub
// itself (web-flow commits web edits, ghost is a deleted user). Their pushes
// say nothing about who wrote the commits.
func arcBotLogin(login string) bool {
	if strings.HasSuffix(login, "[bot]") || people.IsBot(login, "") {
		return true
	}
	switch login {
	case "web-flow", "ghost", "github", "actions-user", "github-merge-queue", "bors", "bors-ng", "homu",
		"mergify", "kodiakhq", "copilot", "github-copilot", "imgbot", "allcontributors", "monorepo-bot":
		return true
	}
	return false
}

// arcPusherKey is the counter key of a pusher login. Logins that are not
// valid GitHub logins still count toward the address's total.
func arcPusherKey(login string) (string, bool) {
	switch {
	case login == "":
		return "_unknown", false
	case arcBotLogin(login):
		return "_bot", false
	case !reGitHubLogin.MatchString(login):
		return "_other", false
	}
	return login, true
}

// arcCredit is one login's credited pushes of an address in this slice.
type arcCredit struct {
	events map[string]bool // repo and push time
	days   map[string]bool
	url    string
	repos  map[string]bool
}

// credits returns, per pusher key, the pushes that first carried each of the
// address's commits. Later pushes of a commit (a merge, a fork sync, another
// branch) are not credited: the one who pushed it first is the likeliest
// author.
func (in *arcIngest) credits(a *arcAddr) map[string]*arcCredit {
	out := map[string]*arcCredit{}
	for _, key := range arcSortedKeys(a.repos) {
		for _, sha := range sortedSet(a.repos[key].shas) {
			o := in.origins[sha]
			if !o.ok || o.repo != key {
				continue
			}
			k, _ := arcPusherKey(o.push.Actor)
			c := out[k]
			if c == nil {
				c = &arcCredit{events: map[string]bool{}, days: map[string]bool{}, repos: map[string]bool{}}
				c.url = arcCommitURL(key, a.repos[key].label, sha)
				out[k] = c
			}
			c.events[key+"@"+o.push.At.Format(time.RFC3339Nano)] = true
			c.days[o.push.At.Format("2006-01-02")] = true
			c.repos[key] = true
		}
	}
	return out
}

// emitPushers stores this slice's pusher counters on each address and login,
// then scores every address whose evidence may have changed. It holds arcMu,
// so the scores written last were computed from every slice's counters.
func (in *arcIngest) emitPushers(addrs []*arcAddr) error {
	arcMu.Lock()
	defer arcMu.Unlock()
	affected := map[string]bool{}
	touched := map[string]bool{}
	for _, a := range addrs {
		cs := in.credits(a)
		if len(cs) == 0 {
			continue
		}
		counters := map[string]any{}
		for k, c := range cs {
			counters[k] = map[string]any{in.slice.Key: map[string]any{"p": len(c.events), "d": len(c.days), "u": c.url}}
			if _, ok := arcPusherKey(k); !ok {
				continue
			}
			aid, err := in.out.Entity(KAccount, "github", k, k, map[string]any{"gharchive_addrs": map[string]any{a.addr: true}})
			if err != nil {
				return err
			}
			for repo := range c.repos {
				if rid := in.repoIDs[repo]; rid != 0 {
					if err := in.out.Edge(aid, rid, "contributed"); err != nil {
						return err
					}
				}
			}
			touched[k] = true
		}
		if _, err := in.out.EntityAt(KEmail, "", a.addr, "", map[string]any{"gharchive_pushers": counters}, engine.AnchorDepth); err != nil {
			return err
		}
		affected[a.addr] = true
	}
	shared := map[string]int{}
	for _, login := range arcSortedKeys(touched) {
		pushed, err := in.loginAddrs(login)
		if err != nil {
			return err
		}
		if len(pushed) >= arcSharedAddrs {
			shared[login] = len(pushed)
			for _, x := range pushed {
				affected[x] = true
			}
		}
	}
	for _, addr := range arcSortedKeys(affected) {
		if err := in.score(addr); err != nil {
			return err
		}
	}
	for _, login := range arcSortedKeys(shared) {
		in.gaps = append(in.gaps, fmt.Sprintf("GH Archive: %s pushed commits of %d company addresses (a maintainer or automation): not tied to one person", login, shared[login]))
	}
	return nil
}

// loginAddrs returns the company addresses a login pushed, over all slices.
func (in *arcIngest) loginAddrs(login string) ([]string, error) {
	id, err := in.env.Store.Lookup(KAccount, "github", login)
	if err != nil || id == 0 {
		return nil, err
	}
	e, err := in.env.Store.Entity(id)
	if err != nil {
		return nil, err
	}
	m, _ := e.Data["gharchive_addrs"].(map[string]any)
	return arcSortedKeys(m), nil
}

// arcTally is one login's pushes of an address over all slices.
type arcTally struct {
	pushes, days int
	url          string
}

// tallies sums an address's stored pusher counters over all slices, and
// returns the total pushes, automation included.
func arcTallies(e store.Entity) (map[string]*arcTally, int) {
	m, _ := e.Data["gharchive_pushers"].(map[string]any)
	out := map[string]*arcTally{}
	total := 0
	for login, v := range m {
		months, _ := v.(map[string]any)
		t := &arcTally{}
		for _, mk := range arcSortedKeys(months) {
			c, _ := months[mk].(map[string]any)
			p, _ := c["p"].(float64)
			d, _ := c["d"].(float64)
			if p > 0 {
				t.pushes += int(p)
				t.days += int(d)
			}
			if u, _ := c["u"].(string); u != "" {
				t.url = u
			}
		}
		total += t.pushes
		out[login] = t
	}
	return out, total
}

// score writes the pusher evidence of one address from its cumulative
// counters (bottomup C.4.3). The feature and value pairs are stable, so a
// later slice replaces the points of an earlier one instead of adding rows.
func (in *arcIngest) score(addr string) error {
	eid, err := in.env.Store.Lookup(KEmail, "", addr)
	if err != nil || eid == 0 {
		return err
	}
	e, err := in.env.Store.Entity(eid)
	if err != nil {
		return err
	}
	tallies, total := arcTallies(e)
	pid, err := personForEmail(in.env, addr)
	if err != nil {
		return err
	}
	for _, login := range arcSortedKeys(tallies) {
		if _, ok := arcPusherKey(login); !ok {
			continue
		}
		t := tallies[login]
		aid, err := in.env.Store.Lookup(KAccount, "github", login)
		if err != nil {
			return err
		}
		if aid == 0 || t.pushes == 0 {
			continue
		}
		addrs, err := in.loginAddrs(login)
		if err != nil {
			return err
		}
		acct, match := float64(arcPtsOtherAccount), float64(arcMatchMinority)
		switch {
		case len(addrs) >= arcSharedAddrs:
			match = 0
		case t.pushes >= 2 && t.days >= 2 && t.pushes*5 >= total*4:
			acct, match = arcPtsDominantAccount, arcMatchDominant
		}
		if err := in.out.Evidence(aid, featArcAccount, addr, acct, t.url); err != nil {
			return err
		}
		if pid == 0 {
			continue
		}
		if match == 0 {
			if err := in.unmatch(pid, aid, addr, t.url); err != nil {
				return err
			}
			continue
		}
		if err := in.out.Match(pid, aid, featArcMatch, addr, match, t.url); err != nil {
			return err
		}
	}
	return nil
}

// unmatch zeroes a pusher match an earlier slice wrote, for a login that has
// since turned out to push many company addresses.
func (in *arcIngest) unmatch(pid, aid int64, addr, url string) error {
	ms, err := in.env.Store.Matches(pid, aid)
	if err != nil {
		return err
	}
	for _, m := range ms {
		if m.Collector == (GHArchive{}).Name() && m.Feature == featArcMatch && m.Value == addr && m.Points != 0 {
			return in.out.Match(pid, aid, featArcMatch, addr, 0, url)
		}
	}
	return nil
}

// summaryGaps turns the ingest's counts into gaps.
func (in *arcIngest) summaryGaps() {
	k := in.slice.Key
	for _, host := range arcSortedKeys(in.unhashed) {
		in.gaps = append(in.gaps, fmt.Sprintf("GH Archive %s: %d hashed addresses at %s not resolved (the archive holds sha1 of the local part and no known address matches)", k, len(in.unhashed[host]), host))
	}
	if in.foreign > 0 {
		in.gaps = append(in.gaps, fmt.Sprintf("GH Archive %s: %d rows with an address outside the seed domains were ignored", k, in.foreign))
	}
	if len(in.trunc) > 0 {
		in.gaps = append(in.gaps, fmt.Sprintf("GH Archive %s: %d pushes listed only part of their commits (at most 20): other company commits in them were not seen", k, len(in.trunc)))
	}
	if in.copies > 0 {
		in.gaps = append(in.gaps, fmt.Sprintf("GH Archive %s: %d company commits were seen only as later pushes into unknown repositories (fork syncs, mirrors) and were not recorded there", k, in.copies))
	}
	if in.notNew > 0 {
		in.gaps = append(in.gaps, fmt.Sprintf("GH Archive %s: %d unknown repositories received company commits only as already pushed (distinct=false) and were not added", k, in.notNew))
	}
	if in.deferred > 0 {
		in.gaps = append(in.gaps, fmt.Sprintf("GH Archive %s: %d company addresses recorded without a person: %s reached", k, in.deferred, maxPeopleVar))
	}
}

func init() {
	register(GHArchivePlan{}, GHArchive{})
}
