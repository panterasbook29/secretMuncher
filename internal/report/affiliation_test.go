package report

import (
	"path/filepath"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/store"
)

// TestAffiliationArtifacts covers R-A5 (artifacts SPEC 3.2): in an artifact
// repo the commit author is a version's publisher. A publisher whose npm
// account is tied to the company is affiliated even with a personal address,
// a package owned by a company scope makes every publisher affiliated, and an
// untied publisher of a third-party package is not.
func TestAffiliationArtifacts(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	up := func(kind, platform, key string, data map[string]any, pts float64) int64 {
		t.Helper()
		id, _, err := st.UpsertEntity(kind, platform, key, key, data, 1)
		if err != nil {
			t.Fatal(err)
		}
		if pts != 0 {
			if err := st.AddEvidence(store.Evidence{EntityID: id, Collector: "t", Feature: "f", Value: key, Points: pts}); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	up("account", "npm", "jdoe", map[string]any{"registry_emails": map[string]any{"jdoe@gmail.example": true}}, 8)
	up("account", "npm", "stranger", map[string]any{"registry_emails": map[string]any{"s@other.example": true}}, 0)
	scope := up("org", "npm", "acme", nil, 8)
	owned := up("repo", "npm", "@acme/ui", map[string]any{"artifact": "npm", "scope": "company"}, 0)
	if err := st.AddEdge(scope, owned, "owns"); err != nil {
		t.Fatal(err)
	}
	third := up("repo", "npm", "left-pad-ish", map[string]any{"artifact": "npm", "scope": "work_email_commits"}, 0)
	gh := up("repo", "github", "someone/app", map[string]any{"scope": "employee"}, 0)

	a := loadAffiliation(st, func(h string) bool { return h == "acme.example" })
	repo := func(id int64) store.Entity {
		e, err := st.Entity(id)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	for _, c := range []struct {
		name          string
		repo          int64
		author, email string
		want          bool
	}{
		{"tied account, personal address", third, "jdoe", "jdoe@gmail.example", true},
		{"tied account by login only", third, "JDoe", "other@gmail.example", true},
		{"untied publisher", third, "stranger", "s@other.example", false},
		{"company scope package, any publisher", owned, "contractor", "c@other.example", true},
		{"seed address", third, "x", "dev@acme.example", true},
		{"login means nothing outside artifacts", gh, "jdoe", "nobody@other.example", false},
	} {
		if got := a.isFor(repo(c.repo), c.author, c.email); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// is(email) alone already counts the tied account's registry address.
	if !a.is("jdoe@gmail.example") || a.is("s@other.example") {
		t.Error("registry address of a tied account not counted, or an untied one counted")
	}
}
