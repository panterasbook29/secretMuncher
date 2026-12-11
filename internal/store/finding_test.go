package store

import (
	"path/filepath"
	"testing"
)

func openFindingStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// MirrorStats counts only repos with a mirror on disk, groups them by scope,
// platform and artifact flag, and sums the measured disk_kb over the
// platform's size_kb estimate.
func TestMirrorStats(t *testing.T) {
	s := openFindingStore(t)
	repos := []struct {
		platform, key string
		data          map[string]any
	}{
		{"github", "acme/a", map[string]any{"mirror_path": "/m/a", "mirrored_scope": "company", "size_kb": 100.0, "disk_kb": 40.0}},
		{"github", "acme/b", map[string]any{"mirror_path": "/m/b", "mirrored_scope": "company", "size_kb": 10.0}},
		{"github", "x/c", map[string]any{"mirror_path": "/m/c", "mirrored_scope": "work_email_commits", "disk_kb": 5.0}},
		{"npm", "Left-Pad", map[string]any{"mirror_path": "/m/d", "mirrored_scope": "company", "artifact": "npm", "disk_kb": 2.0}},
		{"github", "x/none", map[string]any{"mirrored_scope": "employee", "size_kb": 999.0}},
	}
	for _, r := range repos {
		if _, _, err := s.UpsertEntity("repo", r.platform, r.key, r.key, r.data, 1); err != nil {
			t.Fatal(err)
		}
	}
	count, total, err := s.MirrorStats()
	if err != nil {
		t.Fatal(err)
	}
	if total != 40+10+5+2 {
		t.Errorf("total %v, want 57", total)
	}
	want := map[MirrorClass]int{
		{Scope: "company", Platform: "github"}:              2,
		{Scope: "work_email_commits", Platform: "github"}:   1,
		{Scope: "company", Platform: "npm", Artifact: true}: 1,
	}
	if len(count) != len(want) {
		t.Errorf("classes %v", count)
	}
	for c, n := range want {
		if count[c] != n {
			t.Errorf("%+v: %d, want %d", c, count[c], n)
		}
	}
}

// DeleteFindings removes one repo's findings and leaves the others.
func TestDeleteFindings(t *testing.T) {
	s := openFindingStore(t)
	a, _, _ := s.UpsertEntity("repo", "npm", "pkg-a", "", map[string]any{"artifact": "npm"}, 1)
	b, _, _ := s.UpsertEntity("repo", "npm", "pkg-b", "", map[string]any{"artifact": "npm"}, 1)
	for i, id := range []int64{a, a, b} {
		f := Finding{RepoID: id, Scanner: "gitleaks", Rule: "r", SecretHash: "h", File: "f", Commit: "c", Line: i}
		if _, err := s.AddFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteFindings(a); err != nil {
		t.Fatal(err)
	}
	if fs, _ := s.Findings(a); len(fs) != 0 {
		t.Errorf("repo a kept %d findings", len(fs))
	}
	if fs, _ := s.Findings(b); len(fs) != 1 {
		t.Errorf("repo b has %d findings, want 1", len(fs))
	}
	if err := s.DeleteFindings(0); err == nil {
		t.Error("DeleteFindings(0) would match nothing silently")
	}
}
