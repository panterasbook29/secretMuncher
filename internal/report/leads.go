package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
)

// Lead is something the run saw and did not follow: a package name it could
// not tie to the company, a private registry host, a domain that looks like
// the company's. Leads are for a human. No collector expands them.
type Lead struct {
	Kind    string `json:"kind"`    // package, registry or domain
	Subject string `json:"subject"` // npm:<name>, a host, a domain
	Code    string `json:"code,omitempty"`
	Source  string `json:"source"` // the repo, account or org it came from
	Note    string `json:"note"`
}

// Lead kinds.
const (
	LeadPackage  = "package"
	LeadRegistry = "registry"
	LeadDomain   = "domain"
)

// leadCodeRank orders package leads: names open to dependency confusion
// first, names that say least last.
var leadCodeRank = map[string]int{
	"internal_unclaimed": 0, "internal_claimed": 1, "not_public": 2, "co_maintained": 3,
	"self_declared_only": 4, "name_only": 5, "unpublished": 6,
}

var leadKindRank = map[string]int{LeadPackage: 0, LeadRegistry: 1, LeadDomain: 2}

// buildLeads reads the leads the collectors left in entity data.
func buildLeads(items []Item) []Lead {
	var out []Lead
	for _, it := range items {
		src := it.Key
		if it.Platform != "" {
			src = it.Platform + ":" + it.Key
		}
		if m, ok := it.Data["package_leads"].(map[string]any); ok {
			for name, v := range m {
				code, _ := v.(string)
				note := collectors.PackageLeadText(code)
				if note == "" {
					note = code
				}
				out = append(out, Lead{Kind: LeadPackage, Subject: name, Code: code, Source: src, Note: note})
			}
		}
		if m, ok := it.Data["private_registries"].(map[string]any); ok {
			for host, v := range m {
				kind, _ := v.(string)
				out = append(out, Lead{Kind: LeadRegistry, Subject: host, Code: kind, Source: src,
					Note: "private " + kind + " registry named in a manifest: a company host, never contacted"})
			}
		}
		if it.Kind == "domain" && it.Data["lead"] == true {
			var seen []string
			for _, ev := range it.Evidence {
				if len(seen) < 3 && ev.Value != "" {
					seen = append(seen, ev.Value)
				}
			}
			out = append(out, Lead{Kind: LeadDomain, Subject: it.Key, Source: strings.Join(seen, ", "),
				Note: "looks like a company domain and is not a seed: nothing was collected for it"})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return leadKindRank[a.Kind] < leadKindRank[b.Kind]
		}
		if ra, rb := leadRank(a), leadRank(b); ra != rb {
			return ra < rb
		}
		if a.Subject != b.Subject {
			return a.Subject < b.Subject
		}
		return a.Source < b.Source
	})
	return out
}

func leadRank(l Lead) int {
	if r, ok := leadCodeRank[l.Code]; ok {
		return r
	}
	return len(leadCodeRank)
}

// maxLeadsShown caps each kind in report.md. report.json holds all of them.
const maxLeadsShown = 60

// leadsMarkdown writes the leads section. A run without leads writes nothing.
func leadsMarkdown(w io.Writer, leads []Lead) {
	if len(leads) == 0 {
		return
	}
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	p("\n## Leads not followed (%d)\n", len(leads))
	p("Seen during the run and left alone: nothing here was collected, registered or contacted.\n")
	titles := map[string]string{
		LeadPackage:  "Package names",
		LeadRegistry: "Private registries",
		LeadDomain:   "Domains that look like the company's",
	}
	for _, kind := range []string{LeadPackage, LeadRegistry, LeadDomain} {
		var rows []Lead
		for _, l := range leads {
			if l.Kind == kind {
				rows = append(rows, l)
			}
		}
		if len(rows) == 0 {
			continue
		}
		p("**%s (%d)**\n", titles[kind], len(rows))
		p("| Lead | Seen in | Note |")
		p("|---|---|---|")
		for i, l := range rows {
			if i >= maxLeadsShown {
				p("\n%d more are in report.json under leads.", len(rows)-maxLeadsShown)
				break
			}
			p("| `%s` | %s | %s |", esc(l.Subject), esc(l.Source), esc(l.Note))
		}
		p("")
	}
}
