package report

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/store"
	"github.com/panterasbook29/secretMuncher/internal/weblink"
	"github.com/panterasbook29/secretMuncher/internal/xlsx"
)

// XLSXName is the workbook Write puts next to findings.csv.
const XLSXName = "report.xlsx"

// Sheet names, in workbook order.
const (
	SheetSummary  = "Summary"
	SheetSecrets  = "Secrets"
	SheetPeople   = "People"
	SheetAccounts = "Accounts"
	SheetRepos    = "Repos"
	SheetCoverage = "Coverage"
)

// secretsHeader is the findings.csv header. The Secrets sheet repeats it
// column for column so a reviewer can move between the two files.
var secretsHeader = []string{"secret_id", "tier", "score", "reasons", "secret_hash", "redacted", "rule", "scanner", "scope", "repo", "file", "line", "commit", "version",
	"author", "email", "company_author", "date", "on_branch", "in_head", "url", "url_exact", "context"}

// workbookTo renders the workbook. Tests replace it to make the write fail.
var workbookTo = writeWorkbook

// WriteXLSX writes the workbook to path. It goes through a temporary file in
// the same directory, so a failure never leaves a half-written workbook. On
// failure an existing workbook at path is removed as well: it belongs to an
// earlier report and would disagree with the findings.csv just written.
func WriteXLSX(path string, rep *Report) (err error) {
	dir := filepath.Dir(path)
	defer func() {
		if err == nil {
			return
		}
		if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			err = fmt.Errorf("%w (the stale %s could not be removed: %v)", err, path, rerr)
		}
	}()
	f, err := os.CreateTemp(dir, ".report-*.xlsx.tmp")
	if err != nil {
		return fmt.Errorf("xlsx: %w", err)
	}
	tmp := f.Name()
	if err := fillFile(f, rep, dir); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("xlsx: %w", err)
	}
	return nil
}

// fillFile writes the workbook into f and closes it.
func fillFile(f *os.File, rep *Report, dir string) error {
	bw := bufio.NewWriterSize(f, 256<<10)
	err := workbookTo(bw, rep, dir)
	if err == nil {
		err = bw.Flush()
	}
	if err == nil {
		// The other report files are 0640: the workbook holds the same data.
		err = f.Chmod(0o640)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("xlsx: %w", err)
	}
	return nil
}

// writeWorkbook renders every sheet. dir is the directory of findings.csv:
// context paths are made relative to it, as in the CSV.
func writeWorkbook(w io.Writer, rep *Report, dir string) error {
	xw := xlsx.NewWriter(w)
	sheets := []struct {
		name   string
		header []string
		fill   func(emit) error
	}{
		{SheetSummary, []string{"section", "item", "value"}, func(e emit) error { return summaryRows(e, rep) }},
		{SheetSecrets, secretsHeader, func(e emit) error { return secretRows(e, rep, dir) }},
		{SheetPeople, []string{"name", "title", "role_class", "tier", "points", "emails", "accounts", "evidence"}, func(e emit) error { return peopleRows(e, rep) }},
		{SheetAccounts, []string{"platform", "account", "url", "tier", "points", "linked_person", "link", "one_contribution_only", "exists", "renamed_to", "evidence"},
			func(e emit) error { return accountRows(e, rep) }},
		{SheetRepos, []string{"platform", "repo", "url", "scope", "artifact", "mirror", "skip_reason", "fork", "private", "pushed_at", "size_kb",
			"versions_built", "versions_total", "recovered_commits", "findings_visible", "findings_hidden", "mention_class", "domain_hits"},
			func(e emit) error { return repoRows(e, rep) }},
		{SheetCoverage, []string{"type", "collector", "done", "error", "skipped", "running", "subject", "reason", "at"}, func(e emit) error { return coverageRows(e, rep) }},
	}
	for _, sh := range sheets {
		sw, err := xw.NewSheet(sh.name, sh.header, nil)
		if err != nil {
			return fmt.Errorf("sheet %s: %w", sh.name, err)
		}
		if err := sh.fill(sw.Row); err != nil {
			return fmt.Errorf("sheet %s: %w", sh.name, err)
		}
	}
	if err := xw.Close(); err != nil {
		return fmt.Errorf("close workbook: %w", err)
	}
	return nil
}

// emit appends one row to the current sheet.
type emit func(cells ...xlsx.Cell) error

// tc is a text cell.
func tc(v string) xlsx.Cell { return xlsx.T(v) }

// ic is a number cell for a count or an index.
func ic(v int) xlsx.Cell { return xlsx.I(int64(v)) }

// dataNum is a number from entity data (JSON numbers decode as float64) as
// a number cell, anything else as its text.
func dataNum(m map[string]any, k string) xlsx.Cell {
	if f, ok := m[k].(float64); ok {
		return xlsx.N(f)
	}
	return tc(s(m, k))
}

func summaryRows(row emit, rep *Report) error {
	tiers, locs := map[string]int{}, map[string]int{}
	total := 0
	for _, sec := range rep.Secrets {
		tiers[sec.Tier]++
		locs[sec.Tier] += len(sec.Locations)
		total += len(sec.Locations)
	}
	rows := [][]xlsx.Cell{
		{tc("run"), tc("company"), tc(rep.Run.Company)},
		{tc("run"), tc("domains"), tc(strings.Join(rep.Run.Domains, ", "))},
		{tc("run"), tc("created"), tc(rep.Run.Created)},
		{tc("run"), tc("profile"), tc(rep.Run.Profile)},
		{tc("run"), tc("active checks"), tc(activeLine(rep.Run))},
		{tc("run"), tc("email format"), tc(rep.Format)},
	}
	for _, tier := range []string{TierHigh, TierMedium, TierLow, TierNoise, TierDrop} {
		rows = append(rows, []xlsx.Cell{tc("secrets"), tc(tier + " (unique)"), ic(tiers[tier])},
			[]xlsx.Cell{tc("secrets"), tc(tier + " (locations)"), ic(locs[tier])})
	}
	rows = append(rows, []xlsx.Cell{tc("secrets"), tc("total (unique)"), ic(len(rep.Secrets))},
		[]xlsx.Cell{tc("secrets"), tc("total (locations)"), ic(total)})
	for _, k := range sortedKeys(rep.Counts) {
		rows = append(rows, []xlsx.Cell{tc("entities"), tc(k), ic(rep.Counts[k])})
	}
	rows = append(rows, []xlsx.Cell{tc("entities"), tc("private repos left out (owner not tied)"), ic(rep.PrivateDropped)})
	states := map[string]int{}
	for _, byState := range rep.Jobs {
		for st, c := range byState {
			states[st] += c
		}
	}
	rows = append(rows, []xlsx.Cell{tc("coverage"), tc("collectors"), ic(len(rep.Jobs))})
	for _, st := range []string{"done", "error", "skipped", "running"} {
		rows = append(rows, []xlsx.Cell{tc("coverage"), tc("jobs " + st), ic(states[st])})
	}
	rows = append(rows, []xlsx.Cell{tc("coverage"), tc("gaps"), ic(len(rep.Gaps))})
	for _, r := range rows {
		if err := row(r...); err != nil {
			return err
		}
	}
	return nil
}

// secretRows writes the findings.csv rows, in the same order and with the
// same values. Numbers are number cells and the url is a hyperlink. Text is
// not prefixed with an apostrophe as in the CSV: the workbook stores it as
// an inline string with the quotePrefix style instead.
func secretRows(row emit, rep *Report, dir string) error {
	for i, sec := range rep.Secrets {
		for _, l := range sec.Locations {
			if err := row(secretCells(i+1, sec, l, dir)...); err != nil {
				return err
			}
		}
	}
	return nil
}

// secretCells mirrors one record of WriteFindingsCSV. The Secrets sheet test
// compares both files cell by cell, so a change there shows up here.
func secretCells(id int, sec Secret, l Location, dir string) []xlsx.Cell {
	ctx := l.Context
	if rel, err := filepath.Rel(dir, ctx); err == nil && ctx != "" {
		ctx = rel
	}
	reasons := strings.Join(l.Reasons, "; ")
	if l.Outcome != "" {
		reasons = l.Outcome + ": " + l.Why + "; " + reasons
	}
	return []xlsx.Cell{ic(id), tc(sec.Tier), xlsx.N(l.Score), tc(reasons), tc(sec.Hash), tc(sec.Redacted), tc(l.Rule), tc(l.Scanner), tc(l.Scope), tc(l.Repo), tc(l.File),
		ic(l.Line), tc(l.Commit), tc(l.Version), tc(l.Author), tc(l.Email), tc(fmt.Sprint(l.Affiliated)), tc(l.Date), tc(yesNo(l.OnBranch)), tc(yesNo(l.InHead)),
		xlsx.L(l.URL, l.URL), tc(fmt.Sprint(l.URLExact)), tc(ctx)}
}

func peopleRows(row emit, rep *Report) error {
	for _, p := range rep.People {
		accts := make([]string, len(p.Accounts))
		for i, a := range p.Accounts {
			// Markdown bold marks a confirmed account. It means nothing in
			// a cell, and (verify) already marks the unconfirmed ones.
			if strings.HasPrefix(a, "**") && strings.HasSuffix(a, "**") && len(a) >= 4 {
				a = a[2 : len(a)-2]
			}
			accts[i] = a
		}
		if err := row(tc(p.Name), tc(p.Title), tc(p.Role), tc(p.Tier), xlsx.N(p.Points),
			tc(strings.Join(p.Emails, ", ")), tc(strings.Join(accts, ", ")), tc(strings.Join(p.Evidence, ", "))); err != nil {
			return err
		}
	}
	return nil
}

// accountLink is the people an account is linked to and the strongest link.
type accountLink struct {
	people []string
	rel    string
}

// accountLinks maps "platform:label" to the people linked to that account.
func accountLinks(rep *Report) map[string]*accountLink {
	out := map[string]*accountLink{}
	for _, id := range rep.Idents {
		if id.Linked == "" {
			continue
		}
		al := out[id.Account]
		if al == nil {
			al = &accountLink{}
			out[id.Account] = al
		}
		al.people = addUnique(al.people, id.Person)
		if al.rel != "same_as" {
			al.rel = id.Linked
		}
	}
	return out
}

// accountRows lists live accounts in report order, then deleted or renamed
// ones with exists=false, as the Markdown report does.
func accountRows(row emit, rep *Report) error {
	orgMail := companyMailLogins(rep)
	links := accountLinks(rep)
	var live, gone []Item
	byID := map[string]Item{}
	for _, it := range pick(rep.Items, "account", -1000) {
		if s(it.Data, "exists") == "false" {
			gone = append(gone, it)
			continue
		}
		if id := s(it.Data, "gh_id"); id != "" && id != "0" {
			byID[id] = it
		}
		live = append(live, it)
	}
	write := func(it Item, exists bool) error {
		u, _ := weblink.Account(it.Platform, it.Label, it.Data)
		one, renamed := "no", ""
		if exists && driveBy(it) && !orgMail[strings.ToLower(it.Key)] {
			one = "yes"
		}
		if now, ok := byID[s(it.Data, "gh_id")]; !exists && ok {
			renamed = now.Platform + ":" + now.Label
		}
		var people, rel string
		if al := links[it.Platform+":"+it.Label]; al != nil {
			people, rel = strings.Join(al.people, ", "), al.rel
		}
		return row(tc(it.Platform), tc(it.Label), xlsx.L(u, u), tc(it.Tier), xlsx.N(it.Points), tc(people), tc(rel), tc(one),
			tc(fmt.Sprint(exists)), tc(renamed), tc(topEvidence(it, 5)))
	}
	for _, it := range live {
		if err := write(it, true); err != nil {
			return err
		}
	}
	for _, it := range gone {
		if err := write(it, false); err != nil {
			return err
		}
	}
	return nil
}

// repoGroup orders the Repos sheet: collected repos, then code that
// mentions the company, then private repos.
const (
	groupCollected = iota
	groupMention
	groupPrivate
)

type repoRow struct {
	it    Item
	e     store.Entity
	scope string
	group int
}

func repoRows(row emit, rep *Report) error {
	visible, hidden := map[string]int{}, map[string]int{}
	for _, sec := range rep.Secrets {
		for _, l := range sec.Locations {
			if excluded(l.Outcome) {
				hidden[l.Repo]++
			} else {
				visible[l.Repo]++
			}
		}
	}
	var rows []repoRow
	for _, it := range pick(rep.Items, "repo", -1000) {
		e := store.Entity{Kind: it.Kind, Platform: it.Platform, Key: it.Key, Label: it.Label, Points: it.Points, Data: it.Data}
		r := repoRow{it: it, e: e, scope: collectors.RepoScope(e)}
		switch {
		case s(it.Data, "private") == "true":
			r.group = groupPrivate
			if r.scope == "" {
				r.scope = s(it.Data, "scope")
			}
		case r.scope == "":
			continue // not in scope: the report leaves it out too
		case r.scope == collectors.ScopeMention:
			r.group = groupMention
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.group != b.group {
			return a.group < b.group
		}
		if scopeRank[a.scope] != scopeRank[b.scope] {
			return scopeRank[a.scope] < scopeRank[b.scope]
		}
		if a.it.Platform != b.it.Platform {
			return a.it.Platform < b.it.Platform
		}
		return a.it.Key < b.it.Key
	})
	for _, r := range rows {
		it, name := r.it, r.it.Platform+":"+r.it.Label
		u, _ := weblink.Repo(r.e)
		mention := ""
		if r.group == groupMention {
			mention = rep.Mentions[it.Key]
		}
		if err := row(tc(it.Platform), tc(it.Label), xlsx.L(u, u), tc(r.scope), tc(s(it.Data, "artifact")), tc(s(it.Data, "mirror")), tc(s(it.Data, "skip_reason")),
			tc(s(it.Data, "fork")), tc(s(it.Data, "private")), tc(s(it.Data, "pushed_at")), dataNum(it.Data, "size_kb"),
			dataNum(it.Data, "versions_built"), dataNum(it.Data, "versions_total"), dataNum(it.Data, "recovered_commits"),
			ic(visible[name]), ic(hidden[name]), tc(mention), dataNum(it.Data, "domain_hits")); err != nil {
			return err
		}
	}
	return nil
}

// coverageRows lists the job counts per collector, then every gap. Gaps are
// sorted so the sheet does not depend on the order they were recorded in.
func coverageRows(row emit, rep *Report) error {
	for _, c := range sortedKeys(rep.Jobs) {
		j := rep.Jobs[c]
		if err := row(tc("job"), tc(c), ic(j["done"]), ic(j["error"]), ic(j["skipped"]), ic(j["running"])); err != nil {
			return err
		}
	}
	gaps := append([]store.Gap(nil), rep.Gaps...)
	sort.SliceStable(gaps, func(i, j int) bool {
		a, b := gaps[i], gaps[j]
		if a.Collector != b.Collector {
			return a.Collector < b.Collector
		}
		if a.Reason != b.Reason {
			return a.Reason < b.Reason
		}
		return a.Subject < b.Subject
	})
	for _, g := range gaps {
		if err := row(tc("gap"), tc(g.Collector), tc(""), tc(""), tc(""), tc(""), tc(g.Subject), tc(g.Reason), tc(g.At)); err != nil {
			return err
		}
	}
	return nil
}
