// Package report renders a run database as Markdown and JSON.
package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/run"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Item is an entity with its tier and evidence, as exported to JSON.
type Item struct {
	Kind     string           `json:"kind"`
	Platform string           `json:"platform,omitempty"`
	Key      string           `json:"key"`
	Label    string           `json:"label,omitempty"`
	Points   float64          `json:"points"`
	Tier     string           `json:"tier"`
	Data     map[string]any   `json:"data,omitempty"`
	Evidence []store.Evidence `json:"evidence,omitempty"`
}

// Report is the JSON export.
type Report struct {
	Run     run.Config                `json:"run"`
	Items   []Item                    `json:"items"`
	Jobs    map[string]map[string]int `json:"jobs"`
	Failed  []store.Job               `json:"failed_jobs"`
	Gaps    []store.Gap               `json:"gaps"`
	People  []Person                  `json:"people"`
	Idents  []Identity                `json:"identities"`
	Secrets []Secret                  `json:"secrets"`
	Format  string                    `json:"email_format"`
	Counts  map[string]int            `json:"counts"`
}

// Person is a person with linked emails and accounts, for the people table.
type Person struct {
	Name     string   `json:"name"`
	Title    string   `json:"title,omitempty"`
	Role     string   `json:"role_class"`
	Points   float64  `json:"points"`
	Tier     string   `json:"tier"`
	Emails   []string `json:"emails,omitempty"`
	Accounts []string `json:"accounts,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

// Identity is a scored person/account pair.
type Identity struct {
	Person   string   `json:"person"`
	Account  string   `json:"account"`
	Points   float64  `json:"points"`
	Tier     string   `json:"tier"`
	Linked   string   `json:"linked,omitempty"` // same_as, maybe_same_as or ""
	Features []string `json:"features"`
}

func buildIdentities(s *store.Store) ([]Identity, error) {
	pairs, err := collectors.Pairs(s)
	if err != nil {
		return nil, err
	}
	var out []Identity
	for _, p := range pairs {
		if p.Points < engine.Possible {
			continue
		}
		pe, err1 := s.Entity(p.Person)
		ae, err2 := s.Entity(p.Account)
		if err1 != nil || err2 != nil {
			continue
		}
		id := Identity{Person: pe.Label, Account: ae.Platform + ":" + ae.Label, Points: p.Points, Tier: engine.Tier(p.Points), Features: p.Features}
		for _, rel := range []string{"same_as", "maybe_same_as"} {
			if ns, _ := s.Neighbors(p.Person, rel); containsID(ns, p.Account) {
				id.Linked = rel
			}
		}
		out = append(out, id)
	}
	return out, nil
}

func containsID(ids []int64, id int64) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

var roleOrder = map[string]int{"engineering": 0, "devops": 1, "security": 2, "data": 3, "it": 4, "other": 5, "unknown": 6}

func buildPeople(s *store.Store) ([]Person, error) {
	ps, err := s.Entities("person")
	if err != nil {
		return nil, err
	}
	var out []Person
	for _, p := range ps {
		pr := Person{Name: p.Label, Title: fmt.Sprint(p.Data["title"]), Role: fmt.Sprint(p.Data["role_class"]), Points: p.Points, Tier: engine.Tier(p.Points)}
		if p.Data["title"] == nil {
			pr.Title = ""
		}
		if p.Data["role_class"] == nil {
			pr.Role = "unknown"
		}
		listed := map[int64]bool{}
		for _, rel := range []string{"same_as", "maybe_same_as", "has_email", "profile"} {
			ids, err := s.Neighbors(p.ID, rel)
			if err != nil {
				return nil, err
			}
			for _, id := range ids {
				if listed[id] {
					continue
				}
				listed[id] = true
				e, err := s.Entity(id)
				if err != nil {
					continue
				}
				switch {
				case e.Kind == "email":
					if g, _ := e.Data["generated"].(bool); g {
						pr.Emails = append(pr.Emails, e.Key+" (guess)")
					} else {
						pr.Emails = append(pr.Emails, e.Key)
					}
				case rel == "same_as":
					pr.Accounts = append(pr.Accounts, "**"+e.Platform+":"+e.Key+"**")
				case rel == "maybe_same_as":
					pr.Accounts = append(pr.Accounts, e.Platform+":"+e.Key+" (verify)")
				default:
					pr.Accounts = append(pr.Accounts, e.Platform+":"+e.Key)
				}
			}
		}
		ev, err := s.Evidence(p.ID)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, x := range ev {
			if !seen[x.Feature] {
				seen[x.Feature] = true
				pr.Evidence = append(pr.Evidence, fmt.Sprintf("%s(%+g)", x.Feature, x.Points))
			}
		}
		out = append(out, pr)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if roleOrder[out[i].Role] != roleOrder[out[j].Role] {
			return roleOrder[out[i].Role] < roleOrder[out[j].Role]
		}
		return out[i].Points > out[j].Points
	})
	return out, nil
}

// Build collects everything from the store.
func Build(d run.Dir, s *store.Store) (*Report, error) {
	ents, err := s.Entities("")
	if err != nil {
		return nil, err
	}
	rep := &Report{Run: d.Config, Counts: map[string]int{}}
	for _, e := range ents {
		rep.Counts[e.Kind]++
		it := Item{Kind: e.Kind, Platform: e.Platform, Key: e.Key, Label: e.Label, Points: e.Points, Tier: engine.Tier(e.Points), Data: e.Data}
		if e.Kind == "person" {
			continue // exported in the People section with their links
		}
		if e.Kind != "host" { // hosts are numerous and have only CT evidence
			if it.Evidence, err = s.Evidence(e.ID); err != nil {
				return nil, err
			}
		}
		rep.Items = append(rep.Items, it)
	}
	if rep.Jobs, err = s.JobSummary(); err != nil {
		return nil, err
	}
	if rep.Failed, err = s.FailedJobs(); err != nil {
		return nil, err
	}
	if rep.Gaps, err = s.Gaps(); err != nil {
		return nil, err
	}
	if rep.People, err = buildPeople(s); err != nil {
		return nil, err
	}
	if rep.Idents, err = buildIdentities(s); err != nil {
		return nil, err
	}
	if rep.Secrets, err = buildSecrets(s, d.Config.IsSeedDomain); err != nil {
		return nil, err
	}
	rep.Format, _ = s.Meta("email_format")
	return rep, nil
}

// Write emits report.json and report.md into the run directory.
func Write(d run.Dir, rep *Report) (string, string, error) {
	jp := filepath.Join(d.Path, "report.json")
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(jp, b, 0o640); err != nil {
		return "", "", err
	}
	mp := filepath.Join(d.Path, "report.md")
	f, err := os.OpenFile(mp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return "", "", err
	}
	bw := bufio.NewWriter(f)
	Markdown(bw, rep)
	if err := bw.Flush(); err != nil {
		f.Close()
		return "", "", err
	}
	if err := f.Close(); err != nil {
		return "", "", err
	}
	if err := WriteFindingsCSV(filepath.Join(d.Path, "findings.csv"), rep); err != nil {
		return jp, mp, err
	}
	return jp, mp, nil
}

func pick(items []Item, kind string, minPts float64) []Item {
	var out []Item
	for _, it := range items {
		if it.Kind == kind && it.Points >= minPts {
			out = append(out, it)
		}
	}
	return out
}

func topEvidence(it Item, n int) string {
	var parts []string
	seen := map[string]bool{}
	for _, e := range it.Evidence {
		if (e.Points == 0 && len(parts) > 0) || seen[e.Feature] {
			continue
		}
		seen[e.Feature] = true
		parts = append(parts, fmt.Sprintf("%s(%+g)", e.Feature, e.Points))
		if len(parts) == n {
			break
		}
	}
	return strings.Join(parts, ", ")
}

func s(m map[string]any, k string) string {
	if v, ok := m[k]; ok && v != nil {
		return fmt.Sprint(v)
	}
	return ""
}

func esc(v string) string { return strings.ReplaceAll(strings.ReplaceAll(v, "|", `\|`), "\n", " ") }

// Markdown renders the human report.
func Markdown(w io.Writer, rep *Report) {
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	p("# secretMuncher report: %s", rep.Run.Company)
	p("")
	p("Domains: %s  ", strings.Join(rep.Run.Domains, ", "))
	p("Created: %s", rep.Run.Created)
	p("")
	var kinds []string
	for k := range rep.Counts {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	p("| Entity kind | Count |")
	p("|---|---|")
	for _, k := range kinds {
		p("| %s | %d |", k, rep.Counts[k])
	}

	p("\n## Code orgs and owners (possible or better)\n")
	p("| Platform | Owner | Type | Tier | Points | Evidence | Blog / email |")
	p("|---|---|---|---|---|---|---|")
	for _, it := range pick(rep.Items, "org", engine.Possible) {
		p("| %s | %s | %s | %s | %g | %s | %s |", it.Platform, esc(it.Label), s(it.Data, "gh_type"), it.Tier, it.Points,
			esc(topEvidence(it, 4)), esc(strings.Trim(s(it.Data, "blog")+" "+s(it.Data, "email"), " ")))
	}

	p("\n## People (%d)\n", len(rep.People))
	if rep.Format != "" {
		p("Email format: `%s`\n", rep.Format)
	} else {
		p("Email format: not determined yet\n")
	}
	p("| Name | Title | Role | Tier | Points | Emails | Accounts | Evidence |")
	p("|---|---|---|---|---|---|---|---|")
	for _, pr := range rep.People {
		p("| %s | %s | %s | %s | %g | %s | %s | %s |", esc(pr.Name), esc(pr.Title), pr.Role, pr.Tier, pr.Points,
			esc(strings.Join(pr.Emails, ", ")), esc(strings.Join(pr.Accounts, ", ")), esc(strings.Join(pr.Evidence, ", ")))
	}

	p("\n## Identity matches (%d)\n", len(rep.Idents))
	p("Person to account pairs scored on identity evidence. **same_as** (confirmed, 8+) accounts go to code collection, **maybe_same_as** (5 to 7) need a human check. Name-only evidence is capped at %d.\n", collectors.NameOnlyMatchCap)
	p("| Person | Account | Tier | Points | Link | Evidence |")
	p("|---|---|---|---|---|---|")
	for _, id := range rep.Idents {
		p("| %s | %s | %s | %g | %s | %s |", esc(id.Person), esc(id.Account), id.Tier, id.Points, id.Linked, esc(strings.Join(id.Features, ", ")))
	}

	p("\n## Official social accounts\n")
	p("| Platform | Handle | Tier | Evidence |")
	p("|---|---|---|---|")
	for _, it := range pick(rep.Items, "social", engine.Possible) {
		p("| %s | %s | %s | %s |", it.Platform, esc(it.Key), it.Tier, esc(topEvidence(it, 3)))
	}

	repos := pick(rep.Items, "repo", -1000)
	secretsMarkdown(w, rep)

	var collected, mentions []Item
	for _, it := range repos {
		switch collectors.RepoScope(store.Entity{Kind: it.Kind, Platform: it.Platform, Points: it.Points, Data: it.Data}) {
		case "":
		case collectors.ScopeMention:
			mentions = append(mentions, it)
		default:
			collected = append(collected, it)
		}
	}
	p("\n## Repositories in scope (%d)\n", len(collected))
	p("| Repo | Scope | Mirror | Fork | Pushed | Size KB | Recovered commits | Note |")
	p("|---|---|---|---|---|---|---|---|")
	sort.SliceStable(collected, func(i, j int) bool {
		a := collectors.RepoScope(store.Entity{Kind: collected[i].Kind, Platform: collected[i].Platform, Points: collected[i].Points, Data: collected[i].Data})
		b := collectors.RepoScope(store.Entity{Kind: collected[j].Kind, Platform: collected[j].Platform, Points: collected[j].Points, Data: collected[j].Data})
		return scopeRank[a] < scopeRank[b]
	})
	for _, it := range collected {
		scope := collectors.RepoScope(store.Entity{Kind: it.Kind, Platform: it.Platform, Points: it.Points, Data: it.Data})
		p("| %s:%s | %s | %s | %s | %s | %s | %s | %s |", it.Platform, esc(it.Label), scope, s(it.Data, "mirror"), s(it.Data, "fork"),
			s(it.Data, "pushed_at"), s(it.Data, "size_kb"), s(it.Data, "recovered_commits"), esc(s(it.Data, "skip_reason")))
	}
	p("\n## Code elsewhere that mentions company domains (%d repos, not cloned)\n", len(mentions))
	hits := func(it Item) float64 { v, _ := it.Data["domain_hits"].(float64); return v }
	sort.SliceStable(mentions, func(i, j int) bool { return hits(mentions[i]) > hits(mentions[j]) })
	for i, it := range mentions {
		if i >= 100 {
			p("- ... %d more in report.json", len(mentions)-100)
			break
		}
		var paths []string
		for _, ev := range it.Evidence {
			if ev.Feature == "code_mentions_domain" && len(paths) < 3 {
				paths = append(paths, "`"+ev.Value[strings.Index(ev.Value, ":")+1:]+"`")
			}
		}
		p("- %s (%s hits): %s", esc(it.Label), s(it.Data, "domain_hits"), strings.Join(paths, ", "))
	}

	accts := pick(rep.Items, "account", -1000)
	p("\n## Accounts (%d)\n", len(accts))
	p("| Platform | Account | Tier | Evidence |")
	p("|---|---|---|---|")
	for _, it := range accts {
		p("| %s | %s | %s | %s |", it.Platform, esc(it.Label), it.Tier, esc(topEvidence(it, 3)))
	}

	var emails, others []Item
	for _, it := range pick(rep.Items, "email", -1000) {
		if dom := it.Key[strings.LastIndex(it.Key, "@")+1:]; rep.Run.IsSeedDomain(dom) {
			emails = append(emails, it)
		} else {
			others = append(others, it)
		}
	}
	p("\n## Emails on company domains (%d)\n", len(emails))
	for _, it := range emails {
		role := ""
		if s(it.Data, "role_address") == "true" {
			role = " (role address)"
		}
		if s(it.Data, "generated") == "true" {
			role = " (generated from format)"
		}
		p("- %s%s", it.Key, role)
	}
	p("\n%d other addresses (commit authors on company repos, personal emails) are in report.json.", len(others))

	p("\n## Job boards\n")
	p("| Board | Tier | Postings | Tech | On-domain hosts |")
	p("|---|---|---|---|---|")
	for _, it := range pick(rep.Items, "job_board", -1000) {
		p("| %s | %s | %s | %s | %s |", esc(it.Label), it.Tier, s(it.Data, "postings"), esc(s(it.Data, "tech")), esc(s(it.Data, "hosts")))
	}

	var forge []string
	hosts := 0
	for _, it := range rep.Items {
		if it.Kind == "host" {
			hosts++
			if s(it.Data, "forge_like") == "true" {
				forge = append(forge, it.Key)
			}
		}
	}
	p("\n## Hosts\n")
	p("%d hostnames from certificate transparency. Forge or CI-like names (%d):\n", hosts, len(forge))
	for _, h := range forge {
		p("- %s", h)
	}

	variants := pick(rep.Items, "name_variant", -1000)
	p("\n## Name variants searched (%d)\n", len(variants))
	for _, it := range variants {
		weak := ""
		if s(it.Data, "weak") == "true" {
			weak = " (weak)"
		}
		p("- `%s` from %s%s", it.Key, s(it.Data, "source"), weak)
	}

	p("\n## Considered but below threshold\n")
	p("Owners found by search whose profile showed no link to the company. Review for misses.\n")
	low := 0
	for _, it := range rep.Items {
		if it.Kind == "org" && it.Points < engine.Possible {
			low++
			if low <= 200 {
				p("- %s/%s (%g): %s", it.Platform, it.Label, it.Points, esc(topEvidence(it, 2)))
			}
		}
	}
	if low > 200 {
		p("- ... and %d more in report.json", low-200)
	}

	p("\n## Coverage\n")
	p("| Collector | Done | Error | Skipped (not configured) | Running |")
	p("|---|---|---|---|---|")
	var cs []string
	for c := range rep.Jobs {
		cs = append(cs, c)
	}
	sort.Strings(cs)
	for _, c := range cs {
		p("| %s | %d | %d | %d | %d |", c, rep.Jobs[c]["done"], rep.Jobs[c]["error"], rep.Jobs[c]["skipped"], rep.Jobs[c]["running"])
	}
	p("\n### Gaps (%d)\n", len(rep.Gaps))
	if len(rep.Gaps) == 0 {
		p("None recorded.")
	}
	for _, g := range rep.Gaps {
		p("- **%s** %s: %s", g.Collector, esc(g.Subject), esc(g.Reason))
	}
}
