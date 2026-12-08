package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Location is one place a secret was found. The raw secret is never exported.
type Location struct {
	Repo     string `json:"repo"`
	Scope    string `json:"scope"`
	Scanner  string `json:"scanner"`
	Rule     string `json:"rule"`
	File     string `json:"file"`
	Commit   string `json:"commit"`
	Line     int    `json:"line"`
	Author   string `json:"author"`
	Email    string `json:"email"`
	Date     string `json:"date"`
	OnBranch int    `json:"on_branch"`
	InHead   int    `json:"in_head"`
	URL      string `json:"url"`
	Context  string `json:"context,omitempty"`

	Affiliated bool     `json:"company_author"`
	Score      float64  `json:"score"`
	Reasons    []string `json:"reasons"`
}

// Secret groups every location of one secret value.
type Secret struct {
	Hash      string     `json:"secret_hash"`
	Redacted  string     `json:"redacted"`
	Rules     []string   `json:"rules"`
	Scanners  []string   `json:"scanners"`
	Scopes    []string   `json:"scopes"`
	InHead    bool       `json:"in_head"`
	OnBranch  bool       `json:"on_branch"`
	Score     float64    `json:"score"` // best location's rank
	Tier      string     `json:"tier"`
	Reasons   []string   `json:"reasons"`
	Locations []Location `json:"locations"` // best first
}

var scopeRank = map[string]int{
	collectors.ScopeCompany: 0, collectors.ScopeWiki: 1, collectors.ScopeEmployee: 2, collectors.ScopeGist: 3, collectors.ScopeWorkEmail: 4,
}

func locationURL(repo store.Entity, f store.Finding) string {
	switch repo.Platform {
	case "github":
		full := repo.Label
		if strings.HasSuffix(repo.Key, collectors.WikiSuffix) {
			return "https://github.com/" + strings.TrimSuffix(repo.Key, collectors.WikiSuffix) + "/wiki"
		}
		if f.Commit == "" {
			return ""
		}
		u := "https://github.com/" + full + "/blob/" + f.Commit + "/" + (&url.URL{Path: f.File}).EscapedPath()
		if f.Line > 0 {
			u += fmt.Sprintf("#L%d", f.Line)
		}
		return u
	case "gist":
		if u, _ := repo.Data["url"].(string); u != "" && f.Commit != "" {
			return u + "/" + f.Commit
		}
	}
	return ""
}

func buildSecrets(st *store.Store, seed func(string) bool) ([]Secret, error) {
	fs, err := st.Findings(0)
	if err != nil {
		return nil, err
	}
	aff := loadAffiliation(st, seed)
	scanners := map[string]map[string]bool{}
	for _, f := range fs {
		if scanners[f.SecretHash] == nil {
			scanners[f.SecretHash] = map[string]bool{}
		}
		scanners[f.SecretHash][f.Scanner] = true
	}
	repos := map[int64]store.Entity{}
	groups := map[string]*Secret{}
	var order []string
	for _, f := range fs {
		repo, ok := repos[f.RepoID]
		if !ok {
			if repo, err = st.Entity(f.RepoID); err != nil {
				continue
			}
			repos[f.RepoID] = repo
		}
		g := groups[f.SecretHash]
		if g == nil {
			g = &Secret{Hash: f.SecretHash, Redacted: scan.Redact(f.Secret)}
			groups[f.SecretHash] = g
			order = append(order, f.SecretHash)
		}
		scope := collectors.RepoScope(repo)
		g.Rules = addUnique(g.Rules, f.Rule)
		g.Scanners = addUnique(g.Scanners, f.Scanner)
		g.Scopes = addUnique(g.Scopes, scope)
		g.InHead = g.InHead || f.InHead == 1
		g.OnBranch = g.OnBranch || f.OnBranch == 1
		affiliated := aff.is(f.Email)
		score, why := Rank(Signals{
			Rule: f.Rule, Secret: f.Secret, File: f.File, Scope: scope, Affiliated: affiliated, InHead: f.InHead == 1,
			Upstream: upstreamCommit(repo, f, affiliated), Scanners: len(scanners[f.SecretHash]),
		})
		g.Locations = append(g.Locations, Location{
			Repo: repo.Platform + ":" + repo.Label, Scope: scope, Scanner: f.Scanner, Rule: f.Rule, File: f.File, Commit: f.Commit,
			Line: f.Line, Author: f.Author, Email: f.Email, Date: f.Date, OnBranch: f.OnBranch, InHead: f.InHead,
			URL: locationURL(repo, f), Context: f.Context, Affiliated: affiliated, Score: score, Reasons: why,
		})
	}
	out := make([]Secret, 0, len(order))
	for _, h := range order {
		g := groups[h]
		sort.SliceStable(g.Locations, func(i, j int) bool { return g.Locations[i].Score > g.Locations[j].Score })
		best := g.Locations[0]
		g.Score, g.Reasons, g.Tier = best.Score, best.Reasons, TierOf(best.Score)
		out = append(out, *g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.InHead != b.InHead {
			return a.InHead
		}
		return len(a.Locations) > len(b.Locations)
	})
	return out, nil
}

func addUnique(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}

// cell neutralizes spreadsheet formula injection: scanned repos are
// attacker-controlled, and redacted keys start with "-".
func cell(v string) string {
	if v != "" && strings.ContainsAny(v[:1], "=+-@\t\r") {
		return "'" + v
	}
	return v
}

func yesNo(v int) string {
	switch v {
	case 1:
		return "yes"
	case 0:
		return "no"
	}
	return "?"
}

// secretsMarkdown renders the secrets table: one row per unique secret.
func secretsMarkdown(w io.Writer, rep *Report) {
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	n := 0
	for _, s := range rep.Secrets {
		n += len(s.Locations)
	}
	p("\n## Secrets (%d unique, %d locations)\n", len(rep.Secrets), n)
	p("Unverified scanner output (no secret was tested). Values are redacted here and in findings.csv; raw values are in run.db and in the context files under findings/. Every location is in findings.csv, and the context files hold the surrounding lines.\n")
	if len(rep.Secrets) == 0 {
		return
	}
	tiers := map[string]int{}
	for _, sec := range rep.Secrets {
		tiers[sec.Tier]++
	}
	p("Ranked by how likely each one is worth a human's time: a specific detector, a company author, a company repo and still being in HEAD raise it; test or example paths, GUIDs and hashes caught by generic rules, data dumps, and upstream commits in company forks lower it. **%d high, %d medium, %d low.**\n",
		tiers[TierHigh], tiers[TierMedium], tiers[TierLow])
	p("| # | Tier | Rule | Secret | Best location | Author email | In HEAD | On a branch | Locations | Why |")
	p("|---|---|---|---|---|---|---|---|---|---|")
	low := 0
	for i, s := range rep.Secrets {
		if s.Tier == TierLow {
			low++
			if low > maxLowRows {
				continue
			}
		}
		l := s.Locations[0]
		where := fmt.Sprintf("%s `%s`", l.Repo, l.File)
		if l.URL != "" {
			where = fmt.Sprintf("[%s `%s`](%s)", l.Repo, l.File, l.URL)
		}
		// HEAD and branch describe the location shown, not the whole group.
		head := map[int]string{1: "**yes**", 0: "no", -1: "?"}[l.InHead]
		branch := map[int]string{1: "yes", 0: "no (PR or recovered only)", -1: "?"}[l.OnBranch]
		p("| %d | %s | %s | `%s` | %s | %s | %s | %s | %d | %s |", i+1, s.Tier, esc(strings.Join(s.Rules, ", ")), strings.ReplaceAll(esc(s.Redacted), "`", "'"),
			esc(where), esc(l.Email), head, branch, len(s.Locations), esc(strings.Join(s.Reasons, ", ")))
	}
	if low > maxLowRows {
		p("\n%d more low-tier secrets are in findings.csv and report.json.", low-maxLowRows)
	}
}

// maxLowRows keeps the Markdown readable; everything is in the CSV.
const maxLowRows = 25

// WriteFindingsCSV writes every location (secrets redacted) for spreadsheet review.
func WriteFindingsCSV(path string, rep *Report) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	write := func(rec []string) {
		for i := range rec {
			rec[i] = cell(rec[i])
		}
		_ = w.Write(rec)
	}
	write([]string{"secret_id", "tier", "score", "reasons", "secret_hash", "redacted", "rule", "scanner", "scope", "repo", "file", "line", "commit",
		"author", "email", "company_author", "date", "on_branch", "in_head", "url", "context"})
	for i, s := range rep.Secrets {
		for _, l := range s.Locations {
			ctx := l.Context
			if rel, err := filepath.Rel(filepath.Dir(path), ctx); err == nil && ctx != "" {
				ctx = rel
			}
			write([]string{fmt.Sprint(i + 1), s.Tier, fmt.Sprint(l.Score), strings.Join(l.Reasons, "; "), s.Hash, s.Redacted, l.Rule, l.Scanner, l.Scope, l.Repo, l.File, fmt.Sprint(l.Line), l.Commit,
				l.Author, l.Email, fmt.Sprint(l.Affiliated), l.Date, yesNo(l.OnBranch), yesNo(l.InHead), l.URL, ctx})
		}
	}
	w.Flush()
	return w.Error()
}
