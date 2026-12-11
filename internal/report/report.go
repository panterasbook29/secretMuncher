// Package report renders a run database as Markdown and JSON.
package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/names"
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
	// Mentions classifies code-search repos (key -> MentionLead, a noise
	// class, or "" for unclassified).
	Mentions map[string]string `json:"mention_classes,omitempty"`
	// Training counts secret locations in lab, course and CTF material
	// (whatever the profile), for the --profile training hint.
	Training TrainingCount `json:"training_material"`
	// PrivateDropped counts private repos left out because their owner is
	// not tied to the company.
	PrivateDropped int `json:"private_repos_dropped"`
	// Leads are things the run saw and did not follow (leads.go).
	Leads []Lead `json:"leads,omitempty"`
}

// TrainingCount is how much of the secret output is training material.
type TrainingCount struct {
	Locations int `json:"locations"`
	Of        int `json:"of"`
	Repos     int `json:"repos"`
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
		// Hosts are numerous and have only CT evidence, except internal
		// hosts seen in git identities.
		if e.Kind != "host" || e.Data["internal"] == true {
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
	tied := tiedOwners(s, rep.Items)
	rep.Items = dropPrivate(rep, tied)
	rep.Mentions = classifyMentions(rep.Items, tied)
	rep.Leads = buildLeads(rep.Items)
	if rep.Idents, err = buildIdentities(s); err != nil {
		return nil, err
	}
	created, _ := time.Parse(time.RFC3339, d.Config.Created)
	var st secretStats
	if rep.Secrets, st, err = buildSecrets(s, rankOpts{Seed: d.Config.IsSeedDomain, RunCreated: created, Profile: d.Config.Profile,
		Company: companyTokens(d.Config, rep.Items)}); err != nil {
		return nil, err
	}
	rep.Training = TrainingCount{Locations: st.Training, Of: st.Locations, Repos: len(st.TrainingRepos)}
	rep.Format, _ = s.Meta("email_format")
	return rep, nil
}

// WriteOptions turns optional report files off.
type WriteOptions struct {
	NoXLSX bool // --no-xlsx: do not write report.xlsx
}

// Written are the paths of the report files Write produced.
type Written struct {
	JSON, Markdown, CSV string
	// XLSX is the workbook, "" when it was turned off or could not be
	// written.
	XLSX string
	// XLSXErr is why the workbook could not be written. The other files
	// are complete regardless: the workbook is a convenience copy.
	XLSXErr error
}

// Write emits report.json, report.md, findings.csv and report.xlsx into the
// run directory. A workbook failure is returned in Written.XLSXErr, not as
// the error, so it never fails the other files.
func Write(d run.Dir, rep *Report, o WriteOptions) (Written, error) {
	var w Written
	jp := filepath.Join(d.Path, "report.json")
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return w, err
	}
	if err := os.WriteFile(jp, b, 0o640); err != nil {
		return w, err
	}
	w.JSON = jp
	mp := filepath.Join(d.Path, "report.md")
	f, err := os.OpenFile(mp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return w, err
	}
	bw := bufio.NewWriter(f)
	Markdown(bw, rep)
	if err := bw.Flush(); err != nil {
		f.Close()
		return w, err
	}
	if err := f.Close(); err != nil {
		return w, err
	}
	w.Markdown = mp
	cp := filepath.Join(d.Path, "findings.csv")
	if err := WriteFindingsCSV(cp, rep); err != nil {
		return w, err
	}
	w.CSV = cp
	if o.NoXLSX {
		return w, nil
	}
	xp := filepath.Join(d.Path, XLSXName)
	if err := WriteXLSX(xp, rep); err != nil {
		w.XLSXErr = fmt.Errorf("%s: %w", xp, err)
		return w, nil
	}
	w.XLSX = xp
	return w, nil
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

// companyTokens are the words of the company name, the seed domain labels and
// the logins of orgs tied to the company (see Signals.CompanyTokens).
func companyTokens(c run.Config, items []Item) []string {
	out := names.Words(c.Company)
	for _, d := range c.SeedDomains() {
		out = append(out, names.DomainLabel(d))
	}
	for _, it := range items {
		if it.Kind == "org" && it.Points >= engine.Probable {
			out = append(out, it.Key)
		}
	}
	return out
}

// classifyMentions runs MentionNoise over the code-search repos of a run.
// Owners count as tied to the company when they are scored accounts or orgs,
// have identity matches, or are orgs found by the company-name search. Owning
// a repo with company-address commits is not enough: re-uploaders own those.
func classifyMentions(items []Item, tiedOwner map[string]bool) map[string]string {
	var repos []mentionRepo
	for _, it := range items {
		if it.Kind != "repo" || s(it.Data, "scope") != collectors.ScopeMention || s(it.Data, "private") == "true" {
			continue
		}
		r := mentionRepo{Key: it.Key}
		for _, e := range it.Evidence {
			if e.Feature == "code_mentions_domain" {
				_, p, _ := strings.Cut(e.Value, ":")
				r.Paths = append(r.Paths, p)
			}
		}
		repos = append(repos, r)
	}
	return MentionNoise(repos, func(owner string) bool { return tiedOwner[strings.ToLower(owner)] })
}

// tiedOwners are the lowercase logins tied to the company: scored accounts
// and orgs, orgs found by the company-name search, and accounts with identity
// matches. Owning a repo with company-address commits is not enough:
// re-uploaders own those.
func tiedOwners(st *store.Store, items []Item) map[string]bool {
	tiedOwner := map[string]bool{}
	for _, it := range items {
		switch it.Kind {
		case "account", "org":
			if it.Points > 0 {
				tiedOwner[strings.ToLower(it.Key)] = true
			}
			for _, e := range it.Evidence {
				if e.Feature == "search_hit" {
					tiedOwner[strings.ToLower(it.Key)] = true
				}
			}
		}
	}
	if ms, err := st.Matches(0, 0); err == nil {
		for _, m := range ms {
			if a, err := st.Entity(m.AccountID); err == nil {
				tiedOwner[strings.ToLower(a.Key)] = true
			}
		}
	}
	return tiedOwner
}

// dropPrivate removes private repos (seen only because the scanning token can
// read them) whose owner is not tied to the company: they may belong to the
// operator's own organization and must not reach a customer report. Tied
// ones stay, listed in their own section.
func dropPrivate(rep *Report, tied map[string]bool) []Item {
	out := rep.Items[:0]
	for _, it := range rep.Items {
		if it.Kind == "repo" && s(it.Data, "private") == "true" {
			owner, _, _ := strings.Cut(strings.ToLower(it.Key), "/")
			if !tied[owner] {
				rep.PrivateDropped++
				rep.Counts["repo"]--
				continue
			}
		}
		out = append(out, it)
	}
	return out
}

// companyMailLogins are logins used as a git name by a commit address on a
// domain tied to the company: a footprint domain, or one whose name holds a
// company token ("acme-labs.com" for Acme). Such an author is not a drive-by
// even with one contribution. An unrelated employer's domain is no tie.
func companyMailLogins(rep *Report) map[string]bool {
	footprint := map[string]bool{}
	for _, it := range rep.Items {
		if it.Kind == "domain" {
			footprint[strings.ToLower(it.Key)] = true
		}
	}
	// Strong tokens (the joined company name, seed-domain labels, promoted
	// org logins; never a lone generic word such as "security" or "labs")
	// may sit inside a label; a seed-domain label may also be a whole
	// hyphen-separated part of one ("acme-labs.com" for acme.com).
	var toks []string
	part := map[string]bool{}
	for _, v := range names.CompanyVariants(rep.Run.Company, rep.Run.SeedDomains()) {
		if v.Slug && !v.Weak {
			toks = append(toks, strings.ToLower(v.Value))
		}
	}
	for _, d := range rep.Run.SeedDomains() {
		// A label of three letters or fewer ("ups", "hp") is also an
		// ordinary word part ("start-ups", "hp-tuners").
		if l := strings.ToLower(names.DomainLabel(d)); len(l) >= 4 {
			part[l] = true
		}
	}
	for _, it := range rep.Items {
		if it.Kind == "org" && it.Points >= engine.Probable && len(it.Key) >= 5 {
			toks = append(toks, strings.ToLower(it.Key))
		}
	}
	tied := func(dom string) bool {
		if rep.Run.IsSeedDomain(dom) || footprint[dom] || footprint[names.Registrable(dom)] {
			return true
		}
		label := strings.ToLower(names.DomainLabel(dom))
		for _, t := range toks {
			if strings.Contains(label, t) {
				return true
			}
		}
		for _, p := range strings.Split(label, "-") {
			if part[p] {
				return true
			}
		}
		return false
	}
	out := map[string]bool{}
	for _, it := range rep.Items {
		if it.Kind != "email" || s(it.Data, "placeholder") == "true" {
			continue
		}
		_, dom, _ := strings.Cut(strings.ToLower(it.Key), "@")
		if dom == "" || strings.HasSuffix(dom, ".noreply.github.com") || !tied(dom) {
			continue
		}
		if ns, ok := it.Data["git_names"].([]any); ok {
			for _, n := range ns {
				if v, ok := n.(string); ok {
					out[strings.ToLower(v)] = true
				}
			}
		}
	}
	return out
}

// driveBy reports an account whose only scored evidence is a single
// contribution to a company repo, unless its name looks like a bot, a service
// or the project itself (those are leads). The label says only that: whether
// it was an outside pull request or a direct push is not known here.
func driveBy(it Item) bool {
	if reService.MatchString(it.Key) {
		return false
	}
	for _, e := range it.Evidence {
		if e.Points > 0 && e.Feature != "contributor_to_company_repo" {
			return false
		}
		if e.Feature == "contributor_to_company_repo" && strings.Contains(strings.ToLower(e.Value), "/"+strings.ToLower(it.Key)) {
			return false // the account is named like the repo it contributes to
		}
	}
	total := 0.0
	if c, ok := it.Data["contributions"].(map[string]any); ok {
		for _, v := range c {
			n, _ := v.(float64)
			total += n
		}
	}
	return total > 0 && total <= 1
}

var reService = regexp.MustCompile(`(?i)(bot|ci|deploy|build|release|automation|svc|service)([-_]|$)`)

func esc(v string) string { return strings.ReplaceAll(strings.ReplaceAll(v, "|", `\|`), "\n", " ") }

// activeLine states the rules of engagement the run was made under, so a
// reader can tell whether the company's own hosts were contacted.
func activeLine(c run.Config) string {
	if !c.Active {
		return "Active checks: off (passive sources only, the company's own hosts were not contacted beyond its public site)"
	}
	if c.RoE != "" {
		return "Active checks: on (rules of engagement: " + esc(c.RoE) + ")"
	}
	return "Active checks: on (no rules-of-engagement file)"
}

// Markdown renders the human report.
func Markdown(w io.Writer, rep *Report) {
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	p("# secretMuncher report: %s", rep.Run.Company)
	p("")
	p("Domains: %s  ", strings.Join(rep.Run.Domains, ", "))
	p("Created: %s  ", rep.Run.Created)
	p("%s", activeLine(rep.Run))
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

	var collected, mentions, private []Item
	for _, it := range repos {
		if s(it.Data, "private") == "true" {
			private = append(private, it)
			continue
		}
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
	if len(private) > 0 || rep.PrivateDropped > 0 {
		p("\n## Private repositories (%d, not cloned)\n", len(private))
		p("Visible only because the scanning token can read them: not public exposure. Owners are tied to the company.")
		if rep.PrivateDropped > 0 {
			p("%d other private repos, whose owners are not tied to the company, are left out of this report entirely.", rep.PrivateDropped)
		}
		p("")
		for _, it := range private {
			p("- %s (%s)", esc(it.Label), s(it.Data, "scope"))
		}
	}

	byClass := map[string][]Item{}
	for _, it := range mentions {
		byClass[rep.Mentions[it.Key]] = append(byClass[rep.Mentions[it.Key]], it)
	}
	leads, plain := byClass[MentionLead], byClass[MentionPlain]
	p("\n## Code elsewhere that mentions company domains (%d repos, not cloned)\n", len(mentions))
	if n := len(mentions) - len(leads) - len(plain); n > 0 {
		var parts []string
		for _, c := range []string{MentionFeed, MentionDetect, MentionVendor, MentionCopy, MentionList, MentionBlog} {
			if len(byClass[c]) > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", len(byClass[c]), c))
			}
		}
		p("%d are hidden as noise (%s); they are in report.json under mention_classes.\n", n, strings.Join(parts, ", "))
	}
	hits := func(it Item) float64 { v, _ := it.Data["domain_hits"].(float64); return v }
	for _, group := range []struct {
		title string
		items []Item
	}{{"Leads (owner tied to the company, or config files)", leads}, {"Other mentions", plain}} {
		if len(group.items) == 0 {
			continue
		}
		p("**%s (%d)**\n", group.title, len(group.items))
		sort.SliceStable(group.items, func(i, j int) bool { return hits(group.items[i]) > hits(group.items[j]) })
		for i, it := range group.items {
			if i >= 50 {
				p("- ... %d more in report.json", len(group.items)-50)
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
		p("")
	}

	orgMail := companyMailLogins(rep)
	var accts, gone []Item
	byID := map[string]Item{}
	for _, it := range pick(rep.Items, "account", -1000) {
		if s(it.Data, "exists") == "false" {
			gone = append(gone, it)
			continue
		}
		if id := s(it.Data, "gh_id"); id != "" && id != "0" {
			byID[id] = it
		}
		accts = append(accts, it)
	}
	p("\n## Accounts (%d)\n", len(accts))
	p("| Platform | Account | Tier | Evidence |")
	p("|---|---|---|---|")
	for _, it := range accts {
		tier := it.Tier
		if driveBy(it) && !orgMail[strings.ToLower(it.Key)] {
			tier += " (one contribution only)"
		}
		p("| %s | %s | %s | %s |", it.Platform, esc(it.Label), tier, esc(topEvidence(it, 3)))
	}
	if len(gone) > 0 {
		var ls []string
		for _, it := range gone {
			l := it.Platform + ":" + it.Label
			if now, ok := byID[s(it.Data, "gh_id")]; ok && s(it.Data, "gh_id") != "" {
				l += " (renamed to " + now.Label + ")"
			}
			ls = append(ls, l)
		}
		p("\nDeleted or renamed accounts, not scored (their commits still count): %s", esc(strings.Join(ls, ", ")))
	}

	var emails, others []Item
	placeholders := 0
	for _, it := range pick(rep.Items, "email", -1000) {
		if s(it.Data, "placeholder") == "true" {
			placeholders++ // you@example.com, root@kali: not an address
			continue
		}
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
	if placeholders > 0 {
		p("%d placeholder or machine-local git identities (you@example.com, root@localhost) are left out.", placeholders)
	}
	var internal []string
	for _, it := range pick(rep.Items, "host", -1000) {
		if s(it.Data, "internal") != "true" {
			continue
		}
		var who []string
		for _, e := range it.Evidence {
			if e.Feature == "internal_domain_in_git_identity" && len(who) < 3 {
				who = append(who, e.Value)
			}
		}
		internal = append(internal, fmt.Sprintf("- `%s` (in %s)", esc(it.Label), esc(strings.Join(who, ", "))))
	}
	if len(internal) > 0 {
		p("\n## Internal hostnames seen in git identities (%d)\n", len(internal))
		p("Commit author addresses on machine-local hosts that name the company disclose internal domain or host names.\n")
		for _, l := range internal {
			p("%s", l)
		}
	}

	leadsMarkdown(w, rep.Leads)

	p("\n## Job boards\n")
	p("| Board | Tier | Postings | Tech | On-domain hosts |")
	p("|---|---|---|---|---|")
	for _, it := range pick(rep.Items, "job_board", -1000) {
		p("| %s | %s | %s | %s | %s |", esc(it.Label), it.Tier, s(it.Data, "postings"), esc(s(it.Data, "tech")), esc(s(it.Data, "hosts")))
	}

	var forge []string
	hosts := 0
	for _, it := range rep.Items {
		if it.Kind == "host" && s(it.Data, "internal") != "true" {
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
	p("| Collector | Done | Error | Skipped (not configured or over a limit) | Running |")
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
	// Gaps with the same cause (e.g. hundreds of repos over the mirror
	// budget) are listed once, with a count and a few examples.
	type group struct {
		collector, reason string
		subjects          []string
	}
	var groups []*group
	byCause := map[string]*group{}
	for _, g := range rep.Gaps {
		k := g.Collector + "\x00" + g.Reason
		if byCause[k] == nil {
			byCause[k] = &group{collector: g.Collector, reason: g.Reason}
			groups = append(groups, byCause[k])
		}
		byCause[k].subjects = append(byCause[k].subjects, g.Subject)
	}
	for _, g := range groups {
		if len(g.subjects) <= 3 {
			for _, sub := range g.subjects {
				p("- **%s** %s: %s", g.collector, esc(sub), esc(g.reason))
			}
			continue
		}
		ex := make([]string, 3)
		for i := range ex {
			ex[i] = esc(g.subjects[i])
		}
		p("- **%s** %d subjects (e.g. %s): %s", g.collector, len(g.subjects), strings.Join(ex, ", "), esc(g.reason))
	}
}
