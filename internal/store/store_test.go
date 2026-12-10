package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// A database from before gaps had an entity_id is migrated, and a job's
// gaps are cleared without touching other jobs' gaps or legacy rows.
func TestGapMigrationAndClear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`CREATE TABLE gap (id INTEGER PRIMARY KEY, collector TEXT NOT NULL, subject TEXT NOT NULL, reason TEXT NOT NULL, at TEXT NOT NULL);
		INSERT INTO gap(collector,subject,reason,at) VALUES('gh_code_search','domain:acme.com','legacy','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	old.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddJobGap("gh_code_search", 7, "domain:acme.com", "read 10 of 20"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddJobGap("code_mirror", 7, "repo:github:a/b", "too big"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddGap("gh_code_search", "domain:other.com", "legacy, other domain"); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearJobGaps("gh_code_search", 7, "acme.com"); err != nil {
		t.Fatal(err)
	}
	gaps, err := s.Gaps()
	if err != nil {
		t.Fatal(err)
	}
	// The job's own gap and the legacy gap for its subject are gone.
	if len(gaps) != 2 || gaps[0].Collector != "code_mirror" || gaps[1].Subject != "domain:other.com" {
		t.Fatalf("gaps after clear: %+v", gaps)
	}
	// Opening again is a no-op.
	s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	s.Close()
}
