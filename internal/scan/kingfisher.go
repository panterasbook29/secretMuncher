package scan

// Kingfisher (github.com/mongodb/kingfisher, pinned v2.22.0) is the third
// scanner. It reads every object of a repo's object database, so it also sees
// unreachable commits and dangling blobs, and it unpacks archives. It runs as a
// subprocess like the others, always with validation and update checks off.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// KingfisherJobs is the thread count of one Kingfisher process. Its default of
// 16 is too many when several scanners run at once.
var KingfisherJobs = 4

var (
	// ErrPartial means Kingfisher did not cover the whole repo (timeout, an
	// audit line reporting partial or failed scans, or unreadable report
	// lines). The findings returned with it are real: keep them and record a gap.
	ErrPartial = errors.New("kingfisher scan incomplete")
	// ErrValidated means Kingfisher reported validation results although it
	// ran with --no-validate. Every finding of that run is discarded.
	ErrValidated = errors.New("kingfisher reported validated findings despite --no-validate; all findings of this run discarded")
	// ErrPartialClone means the repo is a partial clone. Kingfisher's git
	// library might fetch missing blobs from the promisor remote, so the repo
	// is not scanned.
	ErrPartialClone = errors.New("refusing to scan a partial clone (promisor remote or extensions.partialclone)")
	// ErrNoRuleCache means the warm-up ran but no compiled rule cache appeared.
	// Scans still work, each compiling the rules itself (about 7 s of CPU).
	ErrNoRuleCache = errors.New("no rule cache was written (Kingfisher rejected the cache dir)")
)

// Kingfisher exit codes (docs/USAGE.md "Exit Codes").
const (
	kfNoFindings = 0
	kfNoInputs   = 3
	kfFindings   = 200
	kfValidated  = 205
)

// Meta keys set by ParseKingfisher.
const (
	MetaKFRule     = "kf_rule"            // the rule id as Kingfisher wrote it
	MetaConfidence = "confidence"         // low, medium, high
	MetaKFPrint    = "fingerprint"        // Kingfisher's location fingerprint (not a secret hash)
	MetaValidation = "validation_outcome" // not_attempted, assumed, ...
	MetaKFMember   = "kf_member"          // archive member: Kingfisher's full "outer!inner" path
	MetaKFBlob     = "kf_blob"            // blob id of a blob no commit references
	MetaKFDate     = "kf_date"            // "committer_day": Date must be replaced by the author date
)

// KFDateCommitterDay marks Finding.Date as Kingfisher's day-only committer
// date. ResolveAuthorDates replaces it with the full author date.
const KFDateCommitterDay = "committer_day"

// kingfisherArgs is the single place a Kingfisher argv is built. Every call,
// the cache warm-up included, goes through it so the two safety flags are
// never missing. Flag values use the "=" form so a path starting with "-"
// cannot be read as a flag, and "--" ends the options before the target.
func kingfisherArgs(target, report, cacheDir string) []string {
	jobs := KingfisherJobs
	if jobs < 1 {
		jobs = 1
	}
	args := []string{"scan",
		"--no-validate", "--no-update-check",
		"--no-ignore", // an inline directive must not hide a secret from us
		"--quiet", "--format=jsonl", "--output=" + report,
		"--no-dedup", // keep every location, not one per secret value
		"--git-history=full", "--confidence=medium",
		"--jobs=" + strconv.Itoa(jobs),
		"--git-repo-timeout=0", // the outer Timeout kills the process group instead
	}
	if cacheDir != "" {
		args = append(args, "--rule-cache-dir="+cacheDir)
	}
	return append(args, "--", target)
}

// kingfisherEnv is gitEnv without Kingfisher's own variables. They could add
// provider tokens, move the rule cache or set an alert webhook
// (KINGFISHER_ALERT_REPORT_URL), none of which a local scan may use.
func kingfisherEnv() []string {
	var env []string
	for _, kv := range gitEnv() {
		if strings.HasPrefix(kv, "KF_") || strings.HasPrefix(kv, "KINGFISHER_") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

// Kingfisher scans every object of a local git repo (bare mirrors included)
// with validation and update checks off. Errors: ErrPartial comes with the
// findings read so far, ErrValidated and ErrPartialClone come with none.
func Kingfisher(ctx context.Context, bin, repo, workDir, cacheDir string) ([]Finding, error) {
	target, err := absReal(repo)
	if err != nil {
		return nil, fmt.Errorf("kingfisher target: %w", err)
	}
	if err := refusePartialClone(ctx, target); err != nil {
		return nil, err
	}
	report, err := filepath.Abs(filepath.Join(workDir, "kingfisher.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("kingfisher report path: %w", err)
	}
	if cacheDir != "" {
		if cacheDir, err = filepath.Abs(cacheDir); err != nil {
			return nil, fmt.Errorf("kingfisher cache dir: %w", err)
		}
	}
	_ = os.Remove(report)
	defer os.Remove(report) // holds raw secrets; they belong in run.db only
	_, code, runErr := runCode(ctx, Timeout, kingfisherEnv(), bin, kingfisherArgs(target, report, cacheDir)...)
	switch code {
	case kfValidated:
		// Not even parsed: a run that validated anything is not trusted.
		return nil, fmt.Errorf("%s exit %d: %w", filepath.Base(bin), code, ErrValidated)
	case kfNoInputs:
		return nil, nil // nothing to scan, and no report is written
	case kfNoFindings, kfFindings:
		return readKingfisherReport(report, target)
	case -1:
		// Our Timeout or the caller's deadline: keep what was written. A
		// cancelled run (shutdown) keeps nothing.
		if errors.Is(runErr, errTimedOut) && !errors.Is(ctx.Err(), context.Canceled) {
			return partialAfterTimeout(report, target, runErr)
		}
	}
	return nil, scrubbedRunError(report, target, code, runErr)
}

// partialAfterTimeout keeps what a killed run already wrote. With nothing
// usable it is a plain timeout.
func partialAfterTimeout(report, target string, runErr error) ([]Finding, error) {
	fs, a, err := parseKingfisherFile(report, target)
	if a.Validated > 0 {
		return nil, validatedError(a)
	}
	if err != nil || len(fs) == 0 {
		return nil, runErr
	}
	return fs, fmt.Errorf("%w: %w", ErrPartial, runErr)
}

// scrubbedRunError reports a failed run. stderr is not expected to hold a
// secret with --quiet, but if a report exists every value it holds is redacted
// from the message before it reaches job errors and the report's coverage.
func scrubbedRunError(report, target string, code int, runErr error) error {
	if runErr == nil {
		runErr = fmt.Errorf("unexpected exit code %d", code)
	}
	fs, _, _ := parseKingfisherFile(report, target)
	return fmt.Errorf("kingfisher exit %d: %s", code, scrubSecrets(runErr.Error(), fs))
}

// readKingfisherReport parses a finished run's report and turns coverage
// problems into ErrPartial.
func readKingfisherReport(report, target string) ([]Finding, error) {
	fs, a, err := parseKingfisherFile(report, target)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("kingfisher wrote no report: %w", ErrPartial)
	}
	if a.Validated > 0 {
		return nil, validatedError(a)
	}
	if err != nil {
		return nil, err
	}
	if why := a.incomplete(); why != "" {
		return fs, fmt.Errorf("%w: %s", ErrPartial, why)
	}
	return fs, nil
}

func parseKingfisherFile(report, target string) ([]Finding, KingfisherAudit, error) {
	f, err := os.Open(report)
	if err != nil {
		return nil, KingfisherAudit{}, err
	}
	defer f.Close()
	return parseKingfisher(f, target)
}

// WarmKingfisher compiles Kingfisher's rule database into cacheDir once per
// run, which saves about 7 s of CPU on every later scan. It scans an empty
// directory through the same argv builder as the real scans, so the safety
// flags are present and the rule flags that make up the cache key are the
// same as theirs. The key ignores the target: offline, in a chroot owned by
// the namespace's root, a scan of a mirror reused the cache file the warm-up
// wrote (0.5 s instead of 7 s, no second file). `rules
// compile-cache` was not used because it rejects --no-validate. A failure is
// not fatal: scans then compile on their own.
func WarmKingfisher(ctx context.Context, bin, workDir, cacheDir string) error {
	if cacheDir == "" {
		return errors.New("kingfisher warm-up: no cache dir")
	}
	cacheDir, err := filepath.Abs(cacheDir)
	if err != nil {
		return fmt.Errorf("kingfisher cache dir: %w", err)
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return fmt.Errorf("kingfisher cache dir: %w", err)
	}
	tmp, err := os.MkdirTemp(workDir, "kf-warm-")
	if err != nil {
		return fmt.Errorf("kingfisher warm-up: %w", err)
	}
	defer os.RemoveAll(tmp)
	if tmp, err = filepath.Abs(tmp); err != nil {
		return fmt.Errorf("kingfisher warm-up: %w", err)
	}
	empty := filepath.Join(tmp, "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		return fmt.Errorf("kingfisher warm-up: %w", err)
	}
	_, code, err := runCode(ctx, Timeout, kingfisherEnv(), bin, kingfisherArgs(empty, filepath.Join(tmp, "out.jsonl"), cacheDir)...)
	if code != kfNoFindings && code != kfNoInputs {
		if err == nil {
			err = fmt.Errorf("unexpected exit code %d", code)
		}
		return fmt.Errorf("kingfisher warm-up: %w", err)
	}
	// Kingfisher only logs a warning (hidden by --quiet) when it rejects the
	// cache dir, for example when a directory on its path belongs to another
	// uid, as under a user namespace. An empty dir makes that visible.
	if ents, err := os.ReadDir(cacheDir); err != nil || len(ents) == 0 {
		return fmt.Errorf("kingfisher warm-up: %w", ErrNoRuleCache)
	}
	return nil
}

// absReal is the absolute, symlink-free path of repo. Kingfisher reports
// unreferenced blobs under the path it was given, and the parser recognizes
// them by that prefix.
func absReal(repo string) (string, error) {
	abs, err := filepath.Abs(repo)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// refusePartialClone fails closed: a repo whose config cannot be read is not
// scanned either. The pinned Kingfisher did not lazy-fetch in testing, but
// whether its git library honors GIT_NO_LAZY_FETCH is unverified.
func refusePartialClone(ctx context.Context, repo string) error {
	gitDir := repo
	if st, err := os.Stat(filepath.Join(repo, ".git")); err == nil && st.IsDir() {
		gitDir = filepath.Join(repo, ".git")
	}
	if m, _ := filepath.Glob(filepath.Join(gitDir, "objects", "pack", "*.promisor")); len(m) > 0 {
		return ErrPartialClone
	}
	// Exit 1 from --get-regexp means no key matched.
	_, code, err := runCode(ctx, time.Minute, gitEnv(), "git", "--git-dir="+gitDir, "config", "--local", "--includes",
		"--get-regexp", `^(extensions\.partialclone|remote\..*\.(promisor|partialclonefilter))$`)
	switch {
	case code == 1:
		return nil
	case err == nil:
		return ErrPartialClone
	default:
		return fmt.Errorf("kingfisher: cannot check %s for a partial clone: %w", filepath.Base(repo), err)
	}
}

// KingfisherAudit summarizes a report beyond its findings.
type KingfisherAudit struct {
	Seen         bool // the closing audit line was read
	ScanPartial  int  // audit.summary.scan_partial
	ScanFailed   int  // audit.summary.scan_failed
	BadLines     int  // lines that are not a JSON object (a truncated last line, noise)
	LongLines    int  // lines over the size limit, skipped unread
	ControlFiles int  // findings in the mirror's own files (config, packed-refs, hooks), dropped
	Foreign      int  // findings with no commit outside the repo's object store, dropped
	Validated    int  // findings whose outcome shows a validator ran
}

// incomplete explains why the report does not cover the whole repo, or "".
func (a KingfisherAudit) incomplete() string {
	var why []string
	if !a.Seen {
		why = append(why, "no audit line")
	}
	if a.ScanPartial > 0 || a.ScanFailed > 0 {
		why = append(why, fmt.Sprintf("audit: %d partial, %d failed", a.ScanPartial, a.ScanFailed))
	}
	if a.BadLines > 0 {
		why = append(why, fmt.Sprintf("%d unreadable report lines", a.BadLines))
	}
	if a.LongLines > 0 {
		why = append(why, fmt.Sprintf("%d report lines over %d MB", a.LongLines, maxKFLine>>20))
	}
	return strings.Join(why, ", ")
}

// maxKFLine bounds one report line. A PEM block or a minified file makes long
// snippets, so it is generous. A longer line is skipped and counted.
var maxKFLine = 64 << 20

// The report types decode only what muncher uses. validate_command and
// blast_radius_command hold the raw secret in a shell command and are
// deliberately absent: they are never decoded, stored or logged.
type kfLine struct {
	Rule    *kfRule    `json:"rule"`
	Finding *kfFinding `json:"finding"`
	Audit   *kfAudit   `json:"audit"`
}

type kfRule struct {
	ID string `json:"id"`
}

type kfFinding struct {
	Snippet     string            `json:"snippet"`
	Dependent   map[string]string `json:"dependent_captures"`
	Confidence  json.RawMessage   `json:"confidence"`
	Fingerprint json.RawMessage   `json:"fingerprint"` // a decimal u64 written as a string
	Encoding    string            `json:"encoding"`
	Line        json.RawMessage   `json:"line"`
	Path        string            `json:"path"`
	Validation  struct {
		Outcome string `json:"outcome"`
	} `json:"validation"`
	Git *kfGit `json:"git_metadata"`
}

type kfGit struct {
	Commit struct {
		ID     string   `json:"id"`
		Date   string   `json:"date"` // committer date, day only
		Author kfPerson `json:"author"`
	} `json:"commit"`
	File struct {
		Path string `json:"path"`
	} `json:"file"`
}

type kfPerson struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

type kfAudit struct {
	Summary struct {
		ScanPartial int `json:"scan_partial"`
		ScanFailed  int `json:"scan_failed"`
	} `json:"summary"`
}

// ParseKingfisher reads a Kingfisher JSONL report of a scan of repo (the
// absolute path the scan was given). It returns ErrValidated, and no findings,
// if any finding shows that a validator ran.
func ParseKingfisher(b []byte, repo string) ([]Finding, KingfisherAudit, error) {
	fs, a, err := parseKingfisher(bytes.NewReader(b), repo)
	if a.Validated > 0 {
		return nil, a, validatedError(a)
	}
	return fs, a, err
}

func validatedError(a KingfisherAudit) error {
	return fmt.Errorf("%d findings with a validation result: %w", a.Validated, ErrValidated)
}

// parseKingfisher keeps findings that show validation (counted in
// a.Validated) so an error path can still redact their values. Callers turn a
// nonzero count into ErrValidated.
func parseKingfisher(r io.Reader, repo string) ([]Finding, KingfisherAudit, error) {
	var a KingfisherAudit
	var out []Finding
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, long, err := readLine(br, maxKFLine)
		if long {
			a.LongLines++
		} else if l := bytes.TrimSpace(line); len(l) > 0 {
			if f, ok := parseKFLine(l, repo, &a); ok {
				out = append(out, f)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, a, fmt.Errorf("kingfisher report: %w", err)
		}
	}
	return out, a, nil
}

// readLine returns the next line. A line over max is drained and reported as
// long, with no content, so one huge line costs no more than max bytes.
func readLine(br *bufio.Reader, max int) ([]byte, bool, error) {
	var buf []byte
	long := false
	for {
		chunk, err := br.ReadSlice('\n')
		if !long && len(buf)+len(chunk) > max {
			long, buf = true, nil
		}
		if !long {
			buf = append(buf, chunk...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return buf, long, err
	}
}

// parseKFLine maps one report line. Lines that are not findings return false.
func parseKFLine(l []byte, repo string, a *KingfisherAudit) (Finding, bool) {
	var x kfLine
	if l[0] != '{' || json.Unmarshal(l, &x) != nil {
		a.BadLines++ // the error text is not kept: it can quote the line
		return Finding{}, false
	}
	if x.Audit != nil {
		a.Seen = true
		a.ScanPartial += x.Audit.Summary.ScanPartial
		a.ScanFailed += x.Audit.Summary.ScanFailed
	}
	if x.Finding == nil {
		return Finding{}, false
	}
	if !noValidatorOutcome[x.Finding.Validation.Outcome] {
		a.Validated++
	}
	if x.Rule == nil || x.Rule.ID == "" {
		a.BadLines++ // a finding no rule can be named for is not stored, but counted
		return Finding{}, false
	}
	return mapKF(x.Rule.ID, x.Finding, repo, a)
}

// noValidatorOutcome lists the outcomes a run with --no-validate produces:
// nothing was attempted, or a local check (private keys) ran without network.
// Any other value, including one a later version adds, is read as "a
// validator ran", which fails closed and discards the run.
var noValidatorOutcome = map[string]bool{"": true, "not_attempted": true, "skipped": true,
	"assumed": true, "locally_derived": true, "invalid_material": true}

func mapKF(ruleID string, k *kfFinding, repo string, a *KingfisherAudit) (Finding, bool) {
	if strings.TrimSpace(k.Snippet) == "" {
		return Finding{}, false
	}
	f := Finding{Scanner: "kingfisher", Rule: strings.TrimPrefix(ruleID, "betterleaks."), Secret: k.Snippet,
		Line: rawInt(k.Line), Decoder: strings.ToUpper(k.Encoding), RawV2: dependentRaw(k.Snippet, k.Dependent),
		Meta: map[string]string{MetaKFRule: ruleID}}
	setMeta(f.Meta, MetaValidation, k.Validation.Outcome)
	setMeta(f.Meta, MetaConfidence, rawString(k.Confidence))
	setMeta(f.Meta, MetaKFPrint, rawString(k.Fingerprint))
	p := k.Path
	if p == "" && k.Git != nil {
		p = k.Git.File.Path
	}
	if k.Git == nil || k.Git.Commit.ID == "" {
		return unreferencedBlob(f, p, repo, a)
	}
	c := k.Git.Commit
	f.Commit, f.Author, f.Email = c.ID, c.Author.Name, strings.ToLower(strings.TrimSpace(c.Author.Email))
	if c.Date != "" {
		f.Date = c.Date
		f.Meta[MetaKFDate] = KFDateCommitterDay
	}
	f.File = p
	if outer, ok := archiveOuter(p); ok {
		f.File = outer
		f.Meta[MetaKFMember] = p
	}
	return f, true
}

// unreferencedBlob keeps a finding no commit is attributed to only when it is
// a blob of the scanned object store. Anything else is one of the mirror's
// own files (config, packed-refs, FETCH_HEAD, HEAD, hooks, ...) or outside the
// repo, and is dropped.
func unreferencedBlob(f Finding, p, repo string, a *KingfisherAudit) (Finding, bool) {
	id, member, inRepo := looseBlobID(p, repo)
	if id == "" {
		if inRepo {
			a.ControlFiles++
		} else {
			a.Foreign++
		}
		return Finding{}, false
	}
	f.Meta[MetaKFBlob] = id
	if member != "" {
		f.Meta[MetaKFMember] = id + "!" + member // an archive inside the dangling blob
	}
	return f, true
}

var reObjectPath = regexp.MustCompile(`^([0-9a-f]{2})/([0-9a-f]{38}|[0-9a-f]{62})$`)

// looseBlobID returns the object id of a path of the form
// <repo>/objects/<2 hex>/<rest>[!member], the archive member path if there is
// one, and whether p is inside repo at all. The split at "!" happens after
// the repo prefix is removed, so a "!" in the repo's own path is harmless.
func looseBlobID(p, repo string) (id, member string, inRepo bool) {
	if repo == "" || !filepath.IsAbs(p) || !filepath.IsAbs(repo) {
		return "", "", false
	}
	// The member is cut off before cleaning, so its own "../" cannot move the
	// outer path. A literal prefix test keeps a "!" in the repo path harmless.
	outer := p
	if root := filepath.Clean(repo) + "/"; strings.HasPrefix(p, root) {
		rest, m, _ := strings.Cut(p[len(root):], "!")
		outer, member = root+rest, m
	}
	rel, err := filepath.Rel(filepath.Clean(repo), filepath.Clean(outer))
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", "", false
	}
	rel = filepath.ToSlash(rel)
	for _, objects := range []string{"objects/", ".git/objects/"} {
		if m := reObjectPath.FindStringSubmatch(strings.TrimPrefix(rel, objects)); m != nil && strings.HasPrefix(rel, objects) {
			return m[1] + m[2], member, true
		}
	}
	return "", "", true
}

// archiveExts are containers Kingfisher unpacks. The outer path is cut at the
// first "!" that follows one of them, else at the first "!", so a directory
// whose name holds a "!" still splits at the archive.
var archiveExts = map[string]bool{
	".zip": true, ".jar": true, ".war": true, ".ear": true, ".aar": true, ".apk": true, ".ipa": true,
	".whl": true, ".egg": true, ".nupkg": true, ".vsix": true, ".xpi": true, ".crx": true,
	".tar": true, ".tgz": true, ".gz": true, ".tbz2": true, ".bz2": true, ".txz": true, ".xz": true,
	".zst": true, ".7z": true, ".rar": true, ".docx": true, ".xlsx": true, ".pptx": true,
	".odt": true, ".ods": true, ".odp": true, ".epub": true,
}

func archiveOuter(p string) (string, bool) {
	first := strings.IndexByte(p, '!')
	if first <= 0 {
		return "", false
	}
	for i := first; i < len(p); i++ {
		if p[i] == '!' && archiveExts[strings.ToLower(extBefore(p, i))] {
			return p[:i], true
		}
	}
	return p[:first], true
}

// maxArchiveExt is the longest key of archiveExts, dot included.
const maxArchiveExt = 6

// extBefore is path.Ext(p[:i]) when that extension could be an archive one.
// It looks back at most maxArchiveExt bytes, so a path made of thousands of
// "!" costs linear time, not quadratic.
func extBefore(p string, i int) string {
	w := p[max(0, i-maxArchiveExt):i]
	d := strings.LastIndexByte(w, '.')
	if d < 0 || strings.IndexByte(w[d:], '/') >= 0 {
		return ""
	}
	return w[d:]
}

// dependentRaw joins a composite rule's paired values onto the main one in
// key order: for AWS that is "<key id>:<secret key>", TruffleHog's RawV2 shape.
func dependentRaw(snippet string, dep map[string]string) string {
	if len(dep) == 0 {
		return ""
	}
	keys := make([]string, 0, len(dep))
	for k := range dep {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := []string{snippet}
	for _, k := range keys {
		parts = append(parts, dep[k])
	}
	return strings.Join(parts, ":")
}

// rawString reads a JSON scalar that may be a string or a bare number.
func rawString(m json.RawMessage) string {
	var s string
	if json.Unmarshal(m, &s) == nil {
		return s
	}
	t := strings.TrimSpace(string(m))
	if t == "null" || len(t) > 64 {
		return ""
	}
	return t
}

func rawInt(m json.RawMessage) int {
	n, err := strconv.Atoi(rawString(m))
	if err != nil {
		return 0
	}
	return n
}

func setMeta(m map[string]string, k, v string) {
	if v != "" {
		m[k] = v
	}
}

// scrubSecrets replaces every value the findings hold with its redacted form.
func scrubSecrets(msg string, fs []Finding) string {
	for _, f := range fs {
		vals := []string{f.RawV2, strings.TrimPrefix(f.RawV2, f.Secret+":"), f.Secret}
		for _, v := range vals {
			if v = strings.TrimSpace(v); len(v) >= 4 {
				msg = strings.ReplaceAll(msg, v, Redact(v))
			}
		}
	}
	return msg
}

var reCommitID = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// ResolveAuthorDates replaces Kingfisher's day-only committer dates with the
// full author date from repo, so dates match gitleaks and TruffleHog. Commits
// the repo does not have keep their day-only date and their kf_date mark.
// Call it under the mirror lock.
func ResolveAuthorDates(ctx context.Context, repo string, fs []Finding) error {
	var ids []string
	seen := map[string]bool{}
	for _, f := range fs {
		// Only hex ids go on stdin: "git log --stdin" reads "--"-lines as options.
		if f.Meta[MetaKFDate] == KFDateCommitterDay && reCommitID.MatchString(f.Commit) && !seen[f.Commit] {
			seen[f.Commit] = true
			ids = append(ids, f.Commit)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	dates, err := authorDates(ctx, repo, ids)
	if err != nil {
		return err
	}
	for i := range fs {
		if d, ok := dates[fs[i].Commit]; ok && fs[i].Meta[MetaKFDate] == KFDateCommitterDay {
			fs[i].Date = d
			delete(fs[i].Meta, MetaKFDate)
		}
	}
	return nil
}

func authorDates(ctx context.Context, repo string, ids []string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", repo, "log", "--no-walk=unsorted", "--ignore-missing", "--stdin", "--format=%H%x09%aI")
	cmd.Env = gitEnv()
	cmd.Stdin = strings.NewReader(strings.Join(ids, "\n") + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("author dates: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	dates := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if id, d, ok := strings.Cut(l, "\t"); ok && d != "" {
			dates[id] = d
		}
	}
	return dates, nil
}
