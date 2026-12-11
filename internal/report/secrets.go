package report

import (
	"encoding/csv"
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
	"github.com/panterasbook29/secretMuncher/internal/locctx"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
	"github.com/panterasbook29/secretMuncher/internal/weblink"
)

// Location is one place a secret was found. The raw secret is never exported.
type Location struct {
	Repo     string `json:"repo"`
	Scope    string `json:"scope"`
	Scanner  string `json:"scanner"`
	Rule     string `json:"rule"`
	File     string `json:"file"`
	Commit   string `json:"commit"`
	Version  string `json:"version,omitempty"` // package version or CI run an artifact commit stands for, "" for real git
	Line     int    `json:"line"`
	Author   string `json:"author"`
	Email    string `json:"email"`
	Date     string `json:"date"`
	OnBranch int    `json:"on_branch"`
	InHead   int    `json:"in_head"`
	URL      string `json:"url"`
	URLExact bool   `json:"url_exact"` // URL opens the file at Line in a verified format
	Context  string `json:"context,omitempty"`

	Affiliated bool     `json:"company_author"`
	Score      float64  `json:"score"`
	Reasons    []string `json:"reasons"`
	Class      string   `json:"class"`             // generic, keyword or specific detector
	Outcome    string   `json:"outcome,omitempty"` // noise or drop: not a usable secret
	Why        string   `json:"why,omitempty"`     // reason of the outcome
	Key        string   `json:"key,omitempty"`     // key name before the value (code or config), if any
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
	Tier      string     `json:"tier"`  // high, medium, low, noise or drop
	Reasons   []string   `json:"reasons"`
	Why       string     `json:"why,omitempty"` // noise or drop: the reason
	Locations []Location `json:"locations"`     // best first
}

// rankOpts are the run-level inputs of ranking.
type rankOpts struct {
	Seed       func(host string) bool
	RunCreated time.Time
	Profile    string
	Company    []string // company tokens (see Signals.CompanyTokens)
}

// secretStats are run-level counts gathered while ranking.
type secretStats struct {
	// Training: locations that are lab/course material (TrainingMaterial),
	// counted whatever the profile, for the report's profile hint.
	Training, Locations int
	TrainingRepos       map[string]bool
}

// rankLocation is Rank, replaceable in tests to see the Signals that
// buildSecrets derives from the run database.
var rankLocation = Rank

var scopeRank = map[string]int{
	collectors.ScopeCompany: 0, collectors.ScopeWiki: 1, collectors.ScopeEmployee: 2, collectors.ScopeGist: 3, collectors.ScopeWorkEmail: 4,
}

func buildSecrets(st *store.Store, o rankOpts) ([]Secret, secretStats, error) {
	stats := secretStats{TrainingRepos: map[string]bool{}}
	fs, err := st.Findings(0)
	if err != nil {
		return nil, stats, err
	}
	aff := loadAffiliation(st, o.Seed)
	// Group key: the PEM body for private keys (one key, any encoding), else the hash.
	key := make([]string, len(fs))
	scanners := map[string]map[string]bool{}
	has40 := map[string]bool{}                // repo|commit -> an AWS secret-shaped value is nearby
	repoHashes := map[int64]map[string]bool{} // repo -> secret hashes found there
	for i, f := range fs {
		if rule := CanonRule(f.Rule); rule == "private-key" || rule == "PrivateKey" {
			key[i] = PEMGroupKey(f.Secret)
		}
		if key[i] == "" {
			key[i] = valueHash(f)
		}
		if scanners[key[i]] == nil {
			scanners[key[i]] = map[string]bool{}
		}
		scanners[key[i]][ScannerFamily(f.Scanner, f.Rule)] = true
		if reAWSSecret.MatchString(strings.TrimSpace(f.Secret)) || (f.Scanner == "trufflehog" && f.Rule == "AWS") {
			has40[fmt.Sprint(f.RepoID, "|", f.Commit)] = true
		}
		if repoHashes[f.RepoID] == nil {
			repoHashes[f.RepoID] = map[string]bool{}
		}
		repoHashes[f.RepoID][valueHash(f)] = true
	}
	// Raw values per repo and file: a "key name" equal to one is a
	// neighbouring secret in a list, never exported.
	rawSecrets := map[string]bool{}
	fileValue := func(repo int64, file, v string) string { return fmt.Sprint(repo, "\x00", file, "\x00", v) }
	for _, f := range fs {
		rawSecrets[fileValue(f.RepoID, f.File, strings.TrimSpace(f.Secret))] = true
	}
	repos := map[int64]store.Entity{}
	// sourceRepos lists the repos a package repo links as its source (the
	// "source" edge packages.go writes), read once per repo.
	sources := map[int64][]int64{}
	sourceRepos := func(id int64) []int64 {
		ids, ok := sources[id]
		if !ok {
			ids, _ = st.Neighbors(id, "source")
			sources[id] = ids
		}
		return ids
	}
	repoOf := func(id int64) (store.Entity, bool) {
		if r, ok := repos[id]; ok {
			return r, true
		}
		r, err := st.Entity(id)
		if err != nil {
			return store.Entity{}, false
		}
		repos[id] = r
		return r, true
	}
	groups := map[string]*Secret{}
	var order []string
	for i, f := range fs {
		repo, ok := repoOf(f.RepoID)
		if !ok {
			continue
		}
		g := groups[key[i]]
		if g == nil {
			g = &Secret{Hash: f.SecretHash, Redacted: scan.Redact(f.Secret)}
			groups[key[i]] = g
			order = append(order, key[i])
		}
		scope := collectors.RepoScope(repo)
		g.Rules = addUnique(g.Rules, f.Rule)
		g.Scanners = addUnique(g.Scanners, f.Scanner)
		g.Scopes = addUnique(g.Scopes, scope)
		g.InHead = g.InHead || f.InHead == 1
		g.OnBranch = g.OnBranch || f.OnBranch == 1
		affiliated := aff.isFor(repo, f.Author, f.Email)
		ctx := locctx.Parse(f.Ctx)
		var extra struct {
			Decoder string `json:"decoder"`
			RawV2   string `json:"raw_v2"`
		}
		_ = json.Unmarshal([]byte(f.Extra), &extra)
		sig := Signals{
			Rule: CanonRule(f.Rule), Scanner: f.Scanner, Source: sourceOf(str(repo.Data, "artifact")), Secret: f.Secret, Match: f.Match, File: f.File, Commit: f.Commit, Scope: scope,
			Repo: repo.Platform + ":" + repo.Label, RepoDesc: str(repo.Data, "description"), Decoder: extra.Decoder, RawV2: extra.RawV2,
			Affiliated: affiliated, InHead: f.InHead == 1, Upstream: upstreamCommit(repo, affiliated, ctx),
			Scanners: len(scanners[key[i]]), CommitHas40: has40[fmt.Sprint(f.RepoID, "|", f.Commit)],
			Ctx: ctx, RunCreated: o.RunCreated, Profile: o.Profile, SeedDomain: o.Seed, CompanyTokens: o.Company,
		}
		if parent := str(repo.Data, "parent"); parent != "" {
			if pid, _ := st.Lookup(collectors.KRepo, repo.Platform, strings.ToLower(parent)); pid != 0 {
				if pr, ok := repoOf(pid); ok && str(pr.Data, "mirror") == "full" {
					sig.ParentInScope = true
					sig.ParentHasHash = repoHashes[pid][valueHash(f)]
				}
			}
		}
		if artPackageSource(sig.Source) {
			// A package has no fork parent. Its linked source repo stands
			// in for one, for the build-output rule (fp_artifact.go).
			for _, pid := range sourceRepos(repo.ID) {
				if pr, ok := repoOf(pid); ok && str(pr.Data, "mirror") == "full" {
					sig.ParentInScope = true
					sig.ParentHasHash = sig.ParentHasHash || repoHashes[pid][valueHash(f)]
				}
			}
		}
		r := rankLocation(sig)
		stats.Locations++
		if TrainingMaterial(sig) {
			stats.Training++
			stats.TrainingRepos[sig.Repo] = true
		}
		keyName := ""
		// Keys follow the value's occurrences in the file: export the one
		// that assigns the value on Line (the scanner's occurrence).
		if ctx != nil {
			tried := map[string]bool{}
			for _, k := range ctx.Keys {
				if k == "" || tried[k] || !strings.Contains(ctx.Line, k) {
					continue
				}
				tried[k] = true
				// A padded base64 neighbour loses its '=' in k.
				isSecret := rawSecrets[fileValue(f.RepoID, f.File, k)] || rawSecrets[fileValue(f.RepoID, f.File, k+"=")] || rawSecrets[fileValue(f.RepoID, f.File, k+"==")]
				if plausibleKeyName(k, ctx.Line, f.Secret, isSecret) {
					keyName = k
					break
				}
			}
		}
		link, exact := weblink.Location(repo, f)
		g.Locations = append(g.Locations, Location{
			Repo: repo.Platform + ":" + repo.Label, Scope: scope, Scanner: f.Scanner, Rule: f.Rule, File: f.File, Commit: f.Commit,
			Version: weblink.Version(repo, f.Commit), Line: f.Line, Author: f.Author, Email: f.Email, Date: f.Date, OnBranch: f.OnBranch, InHead: f.InHead,
			URL: link, URLExact: exact, Context: f.Context, Affiliated: affiliated, Score: r.Score, Reasons: r.Reasons,
			Class: r.Class, Outcome: r.Outcome, Why: r.Why, Key: keyName,
		})
	}
	out := make([]Secret, 0, len(order))
	for _, h := range order {
		g := groups[h]
		// Visible locations first, best score first.
		sort.SliceStable(g.Locations, func(i, j int) bool {
			a, b := g.Locations[i], g.Locations[j]
			if excluded(a.Outcome) != excluded(b.Outcome) {
				return !excluded(a.Outcome)
			}
			return a.Score > b.Score
		})
		best := g.Locations[0]
		g.Score, g.Reasons = best.Score, best.Reasons
		switch {
		case !excluded(best.Outcome):
			g.Tier = TierOf(best.Score)
		case allDrop(g.Locations):
			g.Tier, g.Why = TierDrop, best.Why
		default:
			g.Tier, g.Why = TierNoise, firstNoise(g.Locations)
		}
		out = append(out, *g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if tierRank[a.Tier] != tierRank[b.Tier] {
			return tierRank[a.Tier] < tierRank[b.Tier]
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.InHead != b.InHead {
			return a.InHead
		}
		return len(a.Locations) > len(b.Locations)
	})
	return out, stats, nil
}

var tierRank = map[string]int{TierHigh: 0, TierMedium: 1, TierLow: 2, TierNoise: 3, TierDrop: 4}

// reAWSSecret is the shape of an AWS secret access key.
var reAWSSecret = regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`)

func allDrop(ls []Location) bool {
	for _, l := range ls {
		if l.Outcome != OutcomeDrop {
			return false
		}
	}
	return true
}

// firstNoise is the noise reason of the best noise location (drop otherwise).
func firstNoise(ls []Location) string {
	for _, l := range ls {
		if l.Outcome == OutcomeNoise {
			return l.Why
		}
	}
	return ls[0].Why
}

func str(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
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
	hidden := map[string]int{} // noise/drop reason -> secrets
	for _, sec := range rep.Secrets {
		tiers[sec.Tier]++
		if excluded(sec.Tier) {
			hidden[sec.Tier+": "+sec.Why]++
		}
	}
	p("Ranked by how likely each one is worth a human's time: a specific detector, a company author, a company repo and still being in HEAD raise it; test, vendored or upstream code, data dumps, placeholders, expired or sample tokens lower it. **%d high, %d medium, %d low.**\n",
		tiers[TierHigh], tiers[TierMedium], tiers[TierLow])
	if n := tiers[TierNoise] + tiers[TierDrop]; n > 0 {
		p("Hidden as not usable secrets: %d noise and %d dropped (public keys, published sample values). They are in findings.csv and report.json with tier noise or drop.\n", tiers[TierNoise], tiers[TierDrop])
		p("| Hidden because | Secrets |")
		p("|---|---|")
		reasons := sortedKeys(hidden)
		sort.SliceStable(reasons, func(i, j int) bool { return hidden[reasons[i]] > hidden[reasons[j]] })
		for _, r := range reasons {
			p("| %s | %d |", esc(r), hidden[r])
		}
		p("")
	}
	if t := rep.Training; rep.Run.Profile != ProfileTraining && t.Repos >= trainingHintRepos && t.Of > 0 && t.Locations*100 >= t.Of*trainingHintPct {
		p("> %d of %d locations (%d repos) look like lab, course or CTF material. If this company publishes training content, `muncher report --profile training` ranks those lower.\n",
			t.Locations, t.Of, t.Repos)
	}
	if tiers[TierHigh]+tiers[TierMedium]+tiers[TierLow] == 0 {
		return
	}
	folded := bulkGeneric(rep.Secrets)
	p("| # | Tier | Rule | Secret | Best location | Author email | In HEAD / latest | On a branch | Locations | Why |")
	p("|---|---|---|---|---|---|---|---|---|---|")
	low := 0
	for i, s := range rep.Secrets {
		if excluded(s.Tier) {
			continue
		}
		n, isFold := folded[i]
		if isFold && n == 0 {
			continue // folded into an earlier row
		}
		if s.Tier == TierLow {
			low++
			if low > maxLowRows {
				continue
			}
		}
		l := s.Locations[0]
		if isFold {
			where := fmt.Sprintf("%s `%s`", l.Repo, l.File)
			if l.URL != "" {
				where = fmt.Sprintf("[%s `%s`](%s)", l.Repo, l.File, l.URL)
			}
			p("| %d | %s | generic rules | %d values of `%s` | %s | %s | | | %d | folded: generic hits with the same key in one file and commit |", i+1, s.Tier, n,
				strings.ReplaceAll(esc(l.Key), "`", "'"), esc(where), esc(l.Email), n)
			continue
		}
		where := fmt.Sprintf("%s `%s`", l.Repo, l.File)
		if l.URL != "" {
			where = fmt.Sprintf("[%s `%s`](%s)", l.Repo, l.File, l.URL)
		}
		// HEAD and branch describe the location shown, not the whole group.
		head := map[int]string{1: "**yes**", 0: "no", -1: "?"}[l.InHead]
		branch := map[int]string{1: "yes", 0: "no (PR or recovered only)", -1: "?"}[l.OnBranch]
		p("| %d | %s | %s | `%s` | %s | %s | %s | %s | %s | %s |", i+1, s.Tier, esc(strings.Join(s.Rules, ", ")), strings.ReplaceAll(esc(s.Redacted), "`", "'"),
			esc(where), esc(l.Email), head, branch, placeCount(s), esc(strings.Join(s.Reasons, ", ")))
	}
	if low > maxLowRows {
		p("\n%d more low-tier secrets are in findings.csv and report.json.", low-maxLowRows)
	}
}

// valueHash is the secret hash used for grouping. Terraform passwords found
// before the scanner stripped HCL quotes are stored quoted: they hash as the
// unquoted value, so old and new rows of one password group together.
func valueHash(f store.Finding) string {
	if CanonRule(f.Rule) == "hashicorp-tf-password" {
		if u := scan.Unquote(f.Secret); u != f.Secret {
			return scan.Hash(u)
		}
	}
	return f.SecretHash
}

// reKeyName: what a key name looks like (api_key, AWS_SECRET, db.password,
// spring.datasource.password).
var reKeyName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`)

// reDigitRun: a run of digits (aes256Key has one, a random token several).
var reDigitRun = regexp.MustCompile(`[0-9]+`)

// plausibleKeyName reports whether the identifier found before a value can be
// exported as its key name. In a list ("tok1", "tok2") the text before a
// value ends in the previous value, so the name must be assigned on the line
// (name=, name:, "name":, name =>, <name>), must not be a value found in the
// same file, and must not have a live credential format. A command-line flag
// (--user x, -hashes x) also names its value.
func plausibleKeyName(k, line, value string, isSecret bool) bool {
	if !reKeyName.MatchString(k) || isSecret || reStrongValue.MatchString(k) {
		return false
	}
	if strings.Contains(line, "<"+k+">") || strings.Contains(line, "<"+k+" ") {
		return true
	}
	// A long run of letters and digits with no word separator is a token
	// (id:secret pairs), not a name.
	if len(k) >= 16 && !strings.ContainsAny(k, "_.-") && len(reDigitRun.FindAllString(k, 3)) >= 3 {
		return false
	}
	v, _, _ := strings.Cut(strings.TrimSpace(value), "\n")
	v = strings.TrimSuffix(v, "\r")
	if v == "" || strings.Contains(k, v) {
		return false // a name never holds the value itself
	}
	q := "(" + regexp.QuoteMeta(k) + ")"
	// k assigns this value: k=, k:, "k":, k =>, k := or a flag, followed only
	// by quotes, spaces or an opening bracket before the value.
	// Quotes may be escaped (JSON inside a string: \"k\": \"v\").
	re, err := regexp.Compile(`(?:^|[^A-Za-z0-9_.-])` + q + `\\?["'\]]?\s*(?::=|:-|=>|={1,3}|:)\s*(?:\\?["'(\[{` + "`" + `]\s*){0,2}$|(?:^|\s)--?` + q + `(?:=|\s+)["':]*$`)
	if err != nil {
		return false
	}
	for i := 0; i < len(line); {
		j := strings.Index(line[i:], v)
		if j < 0 {
			break
		}
		if m := re.FindStringSubmatchIndex(line[:i+j]); m != nil && (m[2] < 0 || !keyInValue(line, m[2], m[3], i+j)) {
			return true
		}
		i += j + 1
	}
	return false
}

// keyInValue reports a k (line[s:e]) that is itself part of a value, not
// a name: the tail of a base64 token ("ab+cd/<k>= V") or the first half of
// an id:secret pair joined by a bare colon (CREDS=<k>:V, "creds": "<k>:V",
// or a token-shaped <k>:V anywhere).
func keyInValue(line string, s, e, vstart int) bool {
	if s > 1 && (line[s-1] == '/' || line[s-1] == '+') && isB64Byte(line[s-2]) && !strings.ContainsAny(line[s:e], "_.-") {
		return true // not a Windows-style flag (/user:V) or a path-like name (example.com/agent-secret: V)
	}
	if e < len(line) && line[e] == ':' && e+1 == vstart {
		before := strings.TrimRight(line[:s], " \t\"'`")
		return strings.HasSuffix(before, "=") || strings.HasSuffix(before, ":") || tokenShaped(line[s:e])
	}
	return false
}

// tokenShaped: 12+ letters and digits, mixed case, no word separator
// (xvz1evFS4wEEPTGEFPHBog), unlike password, X-Api-Key or aes256Key.
func tokenShaped(k string) bool {
	return len(k) >= 12 && !strings.ContainsAny(k, "_.-") && strings.ContainsAny(k, "0123456789") &&
		strings.ToLower(k) != k && strings.ToUpper(k) != k
}

func isB64Byte(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '+' || b == '/'
}

// maxLowRows keeps the Markdown readable; everything is in the CSV.
const maxLowRows = 25

// Training-profile hint thresholds (R29): repos with lab material, and the
// share of secret locations in it.
const (
	trainingHintRepos = 5
	trainingHintPct   = 5
)

// bulkMin is how many generic values of one key in one file and commit fold
// into a single row.
const bulkMin = 20

// placeCount is the Locations cell: distinct places (scanner duplicates of
// one repo, file and commit merged), with copies of the same file and commit
// in other repos counted apart.
func placeCount(s Secret) string {
	places, files := map[string]bool{}, map[string]bool{}
	for _, l := range s.Locations {
		places[l.Repo+"\x00"+l.File+"\x00"+l.Commit] = true
		files[l.File+"\x00"+l.Commit] = true
	}
	if c := len(places) - len(files); c > 0 {
		return fmt.Sprintf("%d (+%d in copy repos)", len(files), c)
	}
	return fmt.Sprint(len(places))
}

// bulkGeneric folds low secrets that are generic hits of one key in one file
// and commit, when there are at least bulkMin of them: the first secret's
// index maps to the group size, the others to 0. Medium and high secrets and
// any secret with a non-generic location never fold.
func bulkGeneric(secrets []Secret) map[int]int {
	groups := map[string][]int{}
	for i, s := range secrets {
		if s.Tier != TierLow {
			continue
		}
		l := s.Locations[0]
		if l.Key == "" {
			continue
		}
		allGeneric := true
		for _, x := range s.Locations {
			allGeneric = allGeneric && x.Class == ClassGeneric
		}
		if allGeneric {
			k := l.Repo + "\x00" + l.File + "\x00" + l.Commit + "\x00" + l.Key
			groups[k] = append(groups[k], i)
		}
	}
	out := map[int]int{}
	for _, idx := range groups {
		if len(idx) < bulkMin {
			continue
		}
		out[idx[0]] = len(idx)
		for _, i := range idx[1:] {
			out[i] = 0
		}
	}
	return out
}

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
	write([]string{"secret_id", "tier", "score", "reasons", "secret_hash", "redacted", "rule", "scanner", "scope", "repo", "file", "line", "commit", "version",
		"author", "email", "company_author", "date", "on_branch", "in_head", "url", "url_exact", "context"})
	for i, s := range rep.Secrets {
		for _, l := range s.Locations {
			ctx := l.Context
			if rel, err := filepath.Rel(filepath.Dir(path), ctx); err == nil && ctx != "" {
				ctx = rel
			}
			reasons := strings.Join(l.Reasons, "; ")
			if l.Outcome != "" {
				reasons = l.Outcome + ": " + l.Why + "; " + reasons
			}
			write([]string{fmt.Sprint(i + 1), s.Tier, fmt.Sprint(l.Score), reasons, s.Hash, s.Redacted, l.Rule, l.Scanner, l.Scope, l.Repo, l.File, fmt.Sprint(l.Line), l.Commit, l.Version,
				l.Author, l.Email, fmt.Sprint(l.Affiliated), l.Date, yesNo(l.OnBranch), yesNo(l.InHead), l.URL, fmt.Sprint(l.URLExact), ctx})
		}
	}
	w.Flush()
	return w.Error()
}
