// Package store is the run database: entities, evidence, edges, jobs and gaps.
package store

import (
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schema string

// Store wraps the SQLite run database. All writes are serialized.
type Store struct {
	db *sql.DB
	mu sync.Mutex
}

// Entity is one node of the evidence graph.
type Entity struct {
	ID       int64
	Kind     string
	Platform string
	Key      string
	Label    string
	Data     map[string]any
	Depth    int
	Points   float64
}

// Evidence is one observed fact about an entity.
type Evidence struct {
	ID          int64
	EntityID    int64
	Collector   string
	Feature     string
	Value       string
	Points      float64
	URL         string
	RetrievedAt string
}

// Job is one (collector, entity) unit of work.
type Job struct {
	Collector string
	EntityID  int64
	State     string
	Attempts  int
	Error     string
}

// Gap records something that reduced coverage.
type Gap struct {
	Collector, Subject, Reason, At string
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// Open opens (creating if needed) the run database at path.
func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db}, nil
}

// migrate brings databases from older versions up to the current schema.
func migrate(db *sql.DB) error {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('gap') WHERE name='entity_id'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := db.Exec(`ALTER TABLE gap ADD COLUMN entity_id INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	for _, col := range []string{"ctx", "extra"} {
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('finding') WHERE name=?`, col).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := db.Exec(`ALTER TABLE finding ADD COLUMN ` + col + ` TEXT NOT NULL DEFAULT ''`); err != nil {
				return err
			}
		}
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// SetMeta stores a key/value pair.
func (s *Store) SetMeta(k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v)
	return err
}

// Meta reads a key, returning "" when absent.
func (s *Store) Meta(k string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key=?`, k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// AddMetaInt adds delta to the integer counter k (absent counts as 0) and
// returns the new total. The read and the write are one statement, so callers
// in other goroutines or processes never lose an increment. Request and byte
// budgets live here so that a rerun continues from the last total.
func (s *Store) AddMetaInt(k string, delta int64) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The WHERE refuses to treat a non-integer value as 0, which would reset
	// a budget without anyone noticing. It also refuses a sum that overflows,
	// because SQLite would store it as a float and break the counter.
	var v string
	err := s.db.QueryRow(`INSERT INTO meta(key,value) VALUES(?1, CAST(?2 AS TEXT))
		ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(value AS INTEGER) + ?2 AS TEXT)
		WHERE CAST(CAST(value AS INTEGER) AS TEXT) = value
		  AND typeof(CAST(value AS INTEGER) + ?2) = 'integer'
		RETURNING value`, k, delta).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		cur, _ := s.Meta(k) // Meta does not take s.mu
		if _, perr := strconv.ParseInt(cur, 10, 64); perr == nil && cur != "" {
			return 0, fmt.Errorf("meta %q: adding %d to %s overflows", k, delta, cur)
		}
		return 0, fmt.Errorf("meta %q is not an integer counter", k)
	}
	if err != nil {
		return 0, fmt.Errorf("meta %q: add %d: %w", k, delta, err)
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("meta %q: counter is %q, not an integer", k, v)
	}
	return n, nil
}

// MetaInt reads an integer counter written by AddMetaInt (0 when absent).
func (s *Store) MetaInt(k string) (int64, error) {
	v, err := s.Meta(k)
	if err != nil || v == "" {
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("meta %q is not an integer counter", k)
	}
	return n, nil
}

// LowerDepth sets an entity's depth to depth when that is shallower, and
// reports whether it changed. Depth never increases, so a re-emission from a
// longer chain cannot push an anchored entity past --max-depth.
func (s *Store) LowerDepth(id int64, depth int) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE entity SET depth=?1 WHERE id=?2 AND depth>?1`, depth, id)
	if err != nil {
		return false, fmt.Errorf("lower depth of entity %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UpsertEntity inserts an entity or merges into the existing one. Data keys are
// merged (new values win), label is kept unless empty, depth keeps the minimum.
func (s *Store) UpsertEntity(kind, platform, key, label string, data map[string]any, depth int) (int64, bool, error) {
	if key == "" {
		return 0, false, errors.New("empty entity key")
	}
	if data == nil {
		data = map[string]any{}
	}
	js, err := json.Marshal(data)
	if err != nil {
		return 0, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var id int64
	err = s.db.QueryRow(`SELECT id FROM entity WHERE kind=? AND platform=? AND key=?`, kind, platform, key).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res, err := s.db.Exec(`INSERT INTO entity(kind,platform,key,label,data,depth,first_seen) VALUES(?,?,?,?,?,?,?)`,
			kind, platform, key, label, string(js), depth, now())
		if err != nil {
			return 0, false, err
		}
		id, err = res.LastInsertId()
		return id, true, err
	case err != nil:
		return 0, false, err
	}
	_, err = s.db.Exec(`UPDATE entity SET
		label = CASE WHEN ?1 <> '' THEN ?1 ELSE label END,
		data  = json_patch(data, ?2),
		depth = MIN(depth, ?3)
		WHERE id = ?4`, label, string(js), depth, id)
	return id, false, err
}

// AddEvidence records a fact. Duplicate (entity, collector, feature, value) rows are ignored.
func (s *Store) AddEvidence(e Evidence) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO evidence(entity_id,collector,feature,value,points,url,retrieved_at)
		VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(entity_id,collector,feature,value) DO UPDATE SET points=excluded.points, url=excluded.url`,
		e.EntityID, e.Collector, e.Feature, e.Value, e.Points, e.URL, now())
	return err
}

// AddEdge links two entities.
func (s *Store) AddEdge(src, dst int64, rel string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT OR IGNORE INTO edge(src,dst,rel) VALUES(?,?,?)`, src, dst, rel)
	return err
}

// JobGapPrefix marks gaps written by the engine for a failed job, so they can be
// cleared when a retry of the same job succeeds.
const JobGapPrefix = "job failed: "

// ResolveJobGaps deletes engine-recorded job-failure gaps for a subject.
func (s *Store) ResolveJobGaps(collector, subject string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM gap WHERE collector=? AND subject=? AND reason LIKE ?`, collector, subject, JobGapPrefix+"%")
	return err
}

// AddGap records a coverage gap that no job owns.
func (s *Store) AddGap(collector, subject, reason string) error {
	return s.AddJobGap(collector, 0, subject, reason)
}

// AddJobGap records a coverage gap found by the job (collector, entityID).
func (s *Store) AddJobGap(collector string, entityID int64, subject, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO gap(collector,subject,reason,at,entity_id) VALUES(?,?,?,?,?)`, collector, subject, reason, now(), entityID)
	return err
}

// ClearJobGaps deletes the gaps a job recorded last time it ran. Gaps from
// before gaps had an entity_id are matched by a subject ending in ":"+key.
func (s *Store) ClearJobGaps(collector string, entityID int64, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM gap WHERE collector=? AND (entity_id=? OR (entity_id=0 AND substr(subject, -length(?)-1) = ':' || ?))`,
		collector, entityID, key, key)
	return err
}

const scoreSQL = `COALESCE((SELECT SUM(p) FROM (SELECT MAX(points) AS p FROM evidence ev WHERE ev.entity_id = e.id GROUP BY ev.feature)), 0)`

func scanEntities(rows *sql.Rows) ([]Entity, error) {
	defer rows.Close()
	var out []Entity
	for rows.Next() {
		var e Entity
		var data string
		if err := rows.Scan(&e.ID, &e.Kind, &e.Platform, &e.Key, &e.Label, &data, &e.Depth, &e.Points); err != nil {
			return nil, err
		}
		e.Data = map[string]any{}
		_ = json.Unmarshal([]byte(data), &e.Data)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Entities lists entities of a kind (all kinds when kind is ""), with scores, highest first.
func (s *Store) Entities(kind string) ([]Entity, error) {
	q := `SELECT e.id,e.kind,e.platform,e.key,e.label,e.data,e.depth,` + scoreSQL + ` AS pts FROM entity e`
	var args []any
	if kind != "" {
		q += ` WHERE e.kind = ?`
		args = append(args, kind)
	}
	q += ` ORDER BY pts DESC, e.id`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	return scanEntities(rows)
}

// Entity loads one entity by id.
func (s *Store) Entity(id int64) (Entity, error) {
	rows, err := s.db.Query(`SELECT e.id,e.kind,e.platform,e.key,e.label,e.data,e.depth,`+scoreSQL+` FROM entity e WHERE e.id=?`, id)
	if err != nil {
		return Entity{}, err
	}
	es, err := scanEntities(rows)
	if err != nil {
		return Entity{}, err
	}
	if len(es) == 0 {
		return Entity{}, sql.ErrNoRows
	}
	return es[0], nil
}

// Evidence lists the evidence rows for an entity, strongest first.
func (s *Store) Evidence(entityID int64) ([]Evidence, error) {
	rows, err := s.db.Query(`SELECT id,entity_id,collector,feature,value,points,url,retrieved_at FROM evidence WHERE entity_id=? ORDER BY ABS(points) DESC, id`, entityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Evidence
	for rows.Next() {
		var e Evidence
		if err := rows.Scan(&e.ID, &e.EntityID, &e.Collector, &e.Feature, &e.Value, &e.Points, &e.URL, &e.RetrievedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Neighbors returns entity ids linked from src with rel ("" = any).
func (s *Store) Neighbors(src int64, rel string) ([]int64, error) {
	q := `SELECT dst FROM edge WHERE src=?`
	args := []any{src}
	if rel != "" {
		q += ` AND rel=?`
		args = append(args, rel)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Lookup returns the id of an entity, or 0 if it does not exist.
func (s *Store) Lookup(kind, platform, key string) (int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT id FROM entity WHERE kind=? AND platform=? AND key=?`, kind, platform, key).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// Sources returns entity ids with an edge rel pointing at dst.
func (s *Store) Sources(dst int64, rel string) ([]int64, error) {
	rows, err := s.db.Query(`SELECT src FROM edge WHERE dst=? AND rel=? ORDER BY src`, dst, rel)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// JobState returns the state of a job, or "" if it never ran.
func (s *Store) JobState(collector string, entityID int64) (string, int, error) {
	var st string
	var attempts int
	err := s.db.QueryRow(`SELECT state, attempts FROM job WHERE collector=? AND entity_id=?`, collector, entityID).Scan(&st, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, nil
	}
	return st, attempts, err
}

// StartJob marks a job running and bumps its attempt count.
func (s *Store) StartJob(collector string, entityID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO job(collector,entity_id,state,attempts,started_at) VALUES(?,?,'running',1,?)
		ON CONFLICT(collector,entity_id) DO UPDATE SET state='running', attempts=attempts+1, started_at=excluded.started_at, error=''`,
		collector, entityID, now())
	return err
}

// FinishJob sets a job's final state (done | error | skipped) and message.
func (s *Store) FinishJob(collector string, entityID int64, state, msg string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE job SET state=?, error=?, finished_at=? WHERE collector=? AND entity_id=?`,
		state, msg, now(), collector, entityID)
	return err
}

// ResetRunning turns jobs left 'running' by a crash into 'error' so they retry.
func (s *Store) ResetRunning() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE job SET state='error', error='interrupted' WHERE state='running'`)
	return err
}

// JobSummary counts jobs per collector and state.
func (s *Store) JobSummary() (map[string]map[string]int, error) {
	rows, err := s.db.Query(`SELECT collector, state, COUNT(*) FROM job GROUP BY 1,2`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]int{}
	for rows.Next() {
		var c, st string
		var n int
		if err := rows.Scan(&c, &st, &n); err != nil {
			return nil, err
		}
		if out[c] == nil {
			out[c] = map[string]int{}
		}
		out[c][st] = n
	}
	return out, rows.Err()
}

// FailedJobs lists jobs in error state.
func (s *Store) FailedJobs() ([]Job, error) {
	rows, err := s.db.Query(`SELECT collector, entity_id, state, attempts, error FROM job WHERE state='error' ORDER BY collector`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		var j Job
		if err := rows.Scan(&j.Collector, &j.EntityID, &j.State, &j.Attempts, &j.Error); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// Gaps lists all coverage gaps.
func (s *Store) Gaps() ([]Gap, error) {
	rows, err := s.db.Query(`SELECT collector, subject, reason, at FROM gap ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Gap
	for rows.Next() {
		var g Gap
		if err := rows.Scan(&g.Collector, &g.Subject, &g.Reason, &g.At); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
