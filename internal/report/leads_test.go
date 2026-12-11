package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/store"
)

func TestBuildLeads(t *testing.T) {
	items := []Item{
		{Kind: "repo", Platform: "github", Key: "acme/web", Data: map[string]any{
			"package_leads":      map[string]any{"npm:@acme-int/core": "internal_unclaimed", "npm:left-pad": "name_only", "pypi:acmelib": "not_public"},
			"private_registries": map[string]any{"npm.corp.acme.com": "npm"},
		}},
		{Kind: "domain", Key: "acme-labs.io", Data: map[string]any{"lead": true},
			Evidence: []store.Evidence{{Feature: "seen_in_commit_addresses", Value: "acme/web"}}},
		{Kind: "domain", Key: "acme.com", Data: map[string]any{"seed": true}},
		{Kind: "account", Platform: "npm", Key: "jdoe", Data: map[string]any{"package_leads": map[string]any{"npm:x|y": "made_up_code"}}},
	}
	got := buildLeads(items)
	var order []string
	for _, l := range got {
		order = append(order, l.Kind+" "+l.Subject)
	}
	want := []string{
		"package npm:@acme-int/core", "package pypi:acmelib", "package npm:left-pad", "package npm:x|y",
		"registry npm.corp.acme.com", "domain acme-labs.io",
	}
	if strings.Join(order, ", ") != strings.Join(want, ", ") {
		t.Fatalf("leads\n got %v\nwant %v", order, want)
	}
	if got[0].Source != "github:acme/web" || !strings.Contains(got[0].Note, "dependency-confusion") {
		t.Errorf("first lead %+v", got[0])
	}
	if got[3].Note != "made_up_code" {
		t.Errorf("unknown code note %q", got[3].Note)
	}
	if got[5].Source != "acme/web" {
		t.Errorf("domain lead source %q", got[5].Source)
	}

	var b bytes.Buffer
	leadsMarkdown(&b, got)
	md := b.String()
	for _, s := range []string{"## Leads not followed (6)", "**Package names (4)**", "**Private registries (1)**",
		"`npm:x\\|y`", "| `acme-labs.io` | acme/web |"} {
		if !strings.Contains(md, s) {
			t.Errorf("report.md lacks %q:\n%s", s, md)
		}
	}
	b.Reset()
	leadsMarkdown(&b, nil)
	if b.Len() != 0 {
		t.Errorf("a run without leads wrote %q", b.String())
	}

	var many []Lead
	for i := 0; i < maxLeadsShown+5; i++ {
		many = append(many, Lead{Kind: LeadPackage, Subject: "npm:p", Code: "name_only"})
	}
	b.Reset()
	leadsMarkdown(&b, many)
	if !strings.Contains(b.String(), "5 more are in report.json") || strings.Count(b.String(), "`npm:p`") != maxLeadsShown {
		t.Errorf("cap not applied")
	}
}
