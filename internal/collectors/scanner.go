package collectors

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Scanner is one secret scanner run as a collector over full mirrors.
type Scanner struct {
	Tool string // gitleaks | trufflehog | kingfisher
}

func (s Scanner) Name() string { return "scan_" + s.Tool }

func (s Scanner) Accepts(_ *engine.Env, e store.Entity) bool {
	if e.Kind != KRepo {
		return false
	}
	if str(e.Data, "mirror") == mirrorAuthorsState {
		// G10 phase A: only gitleaks limits a scan to the allowed authors, and
		// only their commits' blobs are local.
		return s.Tool == "gitleaks" && str(e.Data, "mirror_path") != "" && RepoScope(e) == ScopeWorkEmail
	}
	if str(e.Data, "mirror") != "full" {
		return false
	}
	// TruffleHog and Kingfisher cannot limit a scan to some authors, and
	// third-party repos are only in scope for the company's own commits.
	// Kingfisher would also write every outsider's raw secrets to the work
	// dir before any filter ran.
	switch s.Tool {
	case "trufflehog", kfTool:
		return RepoScope(e) != ScopeWorkEmail
	}
	return true
}

func (s Scanner) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	envVar := "MUNCHER_" + strings.ToUpper(s.Tool)
	bin, err := scan.Find(s.Tool, envVar)
	if err != nil {
		return fmt.Errorf("%w: %v", engine.ErrNotConfigured, err)
	}
	cacheDir := ""
	switch {
	case s.Tool == kfTool:
		// Before the mirror lock: the warm-up reads no mirror, and other
		// scanners of this mirror need not wait for it.
		cacheDir = kfCacheDir(ctx, env, bin)
		noteSkipped(env)
	case !(Scanner{Tool: kfTool}).Accepts(env, e) && kfWanted(env):
		// Kingfisher gets no job for this repo. Writing its coverage line here
		// too keeps it present in a run where Kingfisher accepts no repo.
		noteSkipped(env)
	}
	dir := str(e.Data, "mirror_path")
	defer lockMirror(dir)()
	work := filepath.Join(env.Run.Path, "work", "scan", s.Tool, strconv.FormatInt(e.ID, 10))
	if err := os.MkdirAll(work, 0o750); err != nil {
		return err
	}
	// In third-party repos only the company's own people are in scope.
	var allowed map[string]bool
	var authors []string
	if RepoScope(e) == ScopeWorkEmail {
		if allowed, err = allowedAuthors(env.Store, e.ID); err != nil {
			return err
		}
		authors = sortedSet(allowed)
	}
	partial := str(e.Data, "mirror") == mirrorAuthorsState
	if partial {
		// Read under the lock: code_mirror may have rebuilt the mirror while
		// this job waited, and only the authors it fetched blobs for are local.
		cur, err := env.Store.Entity(e.ID)
		if err != nil {
			return err
		}
		if str(cur.Data, "mirror") != mirrorAuthorsState || str(cur.Data, "mirror_path") != dir {
			// Changed meanwhile: whoever changed it re-queued the scans.
			env.Log.Info("scan: mirror changed while waiting", "tool", s.Tool, "repo", e.Key, "mirror", str(cur.Data, "mirror"))
			return nil
		}
		e = cur
		allowed = fetchedAuthors(allowed, e.Data["mirror_authors"])
		authors = sortedSet(allowed)
	}
	if partial && s.Tool == "gitleaks" {
		noteTrufflehogSkipped(env)
	}
	var fs []scan.Finding
	switch {
	case s.Tool == "gitleaks" && partial:
		fs, err = scanAuthorsMirror(ctx, env, e, bin, dir, work, authors)
	case s.Tool == "gitleaks":
		fs, err = scan.Gitleaks(ctx, bin, dir, work, authors)
	case partial:
		// Accepts refuses these: fail closed if a caller skipped it.
		return fmt.Errorf("%s cannot scan an author-only mirror", s.Tool)
	case s.Tool == "trufflehog":
		if err := aliasRefs(ctx, dir, true); err != nil {
			return err
		}
		fs, err = scan.Trufflehog(ctx, bin, dir)
		_ = aliasRefs(context.WithoutCancel(ctx), dir, false)
	case s.Tool == kfTool:
		// No aliasRefs: Kingfisher reads every object, PR heads included.
		fs, err = runKingfisher(ctx, env, e, out, bin, dir, work, cacheDir)
	default:
		return fmt.Errorf("unknown scanner %q", s.Tool)
	}
	if err != nil {
		return err
	}
	added, dropped := 0, 0
	for _, f := range fs {
		// The same normalization allowedAuthors applies to evidence values.
		if allowed != nil && !allowed[normOrLower(f.Email)] {
			dropped++
			continue
		}
		isNew, err := env.Store.AddFinding(store.Finding{
			RepoID: e.ID, Scanner: f.Scanner, Rule: f.Rule, SecretHash: scan.Hash(f.Secret), Secret: f.Secret,
			File: f.File, Commit: f.Commit, Author: f.Author, Email: f.Email, Date: f.Date, Line: f.Line, Match: f.Match,
			OnBranch: -1, InHead: -1, Extra: findingExtra(f),
		})
		if err != nil {
			return err
		}
		if isNew {
			added++
		}
	}
	if err := locateFindings(ctx, env, e); err != nil {
		out.Gap("repo:"+e.Platform+":"+e.Key, "finding context: "+err.Error())
	}
	env.Log.Info("scan", "tool", s.Tool, "repo", e.Key, "findings", len(fs), "new", added, "out_of_scope_authors", dropped)
	return nil
}

// aliasPrefix holds temporary branches pointing at PR heads and recovered
// commits, for scanners that clone the mirror (a clone copies branches and tags only).
const aliasPrefix = "refs/heads/__secretmuncher_alias__/"

// aliasRefs adds (on) or removes the alias branches. The sources are every
// platform's PR or MR head prefix (platforms.go) and muncher's recovered
// commits, so TruffleHog also sees GitLab merge requests and Hugging Face PRs.
func aliasRefs(ctx context.Context, dir string, on bool) error {
	src := prRefPrefixes()
	if !on {
		src = []string{aliasPrefix}
	} else if b, _ := gitCmd(ctx, dir, "for-each-ref", "--count=1", aliasPrefix).Output(); len(bytes.TrimSpace(b)) > 0 {
		// Left over from an interrupted scan (nothing else writes there): clear it first.
		if err := aliasRefs(ctx, dir, false); err != nil {
			return err
		}
	}
	b, err := gitCmd(ctx, dir, append([]string{"for-each-ref", "--format=%(objectname) %(refname)"}, src...)...).Output()
	if err != nil {
		return fmt.Errorf("list refs: %w", err)
	}
	var stdin strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		sha, ref, ok := strings.Cut(l, " ")
		if !ok {
			continue
		}
		if on {
			fmt.Fprintf(&stdin, "update %s%s %s\n", aliasPrefix, strings.TrimPrefix(ref, "refs/"), sha)
		} else {
			fmt.Fprintf(&stdin, "delete %s\n", ref)
		}
	}
	if stdin.Len() == 0 {
		return nil
	}
	cmd := gitCmd(ctx, dir, "update-ref", "--stdin")
	cmd.Stdin = strings.NewReader(stdin.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("update-ref: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// onBranch reports whether a commit is reachable from a real branch or tag (1),
// only from PR or recovered refs (0), or unknown (-1).
func onBranch(ctx context.Context, dir, commit string) int {
	if !reSHA.MatchString(commit) {
		return -1
	}
	b, err := gitCmd(ctx, dir, "for-each-ref", "--contains", commit, "--format=%(refname)", "refs/heads/", "refs/tags/").Output()
	if err != nil {
		return -1
	}
	for _, ref := range strings.Fields(string(b)) {
		if !strings.HasPrefix(ref, aliasPrefix) {
			return 1
		}
	}
	return 0
}

// contextLines is how much surrounding code is saved per finding.
const contextLines = 20

// maxContextPerSecret bounds the context files written for one secret value.
const maxContextPerSecret = 3

// locateFindings fills in, for this repo's findings: whether the commit is on a
// branch (or only reachable from PR or recovered refs), whether the secret is
// still in the file at HEAD, a context file with the surrounding lines, and the
// triage context (captureCtx). Private keys that captureCtx rescues from behind
// a swallowed BEGIN marker are located in a second pass.
func locateFindings(ctx context.Context, env *engine.Env, e store.Entity) error {
	for pass := 0; pass < 2; pass++ {
		fs, err := env.Store.Findings(e.ID)
		if err != nil {
			return err
		}
		if err := locateBranches(ctx, env, e, fs); err != nil {
			return err
		}
		added, err := captureCtx(ctx, env, e, fs)
		if err != nil || added == 0 {
			return err
		}
	}
	return nil
}

// locateBranches sets on_branch, in_head and the context file of the findings
// not located yet (on_branch -1).
func locateBranches(ctx context.Context, env *engine.Env, e store.Entity, fs []store.Finding) error {
	dir := str(e.Data, "mirror_path")
	written, err := env.Store.ContextCounts()
	if err != nil {
		return err
	}
	headOK := gitCmd(ctx, dir, "rev-parse", "--verify", "--quiet", "HEAD^{commit}").Run() == nil
	branchOf := map[string]int{}
	type headFile struct {
		body    []byte
		missing bool // path not in HEAD
		unknown bool // too big or unreadable
	}
	heads := map[string]headFile{}
	for _, f := range fs {
		if f.OnBranch != -1 {
			continue
		}
		ob, ok := branchOf[f.Commit]
		if !ok {
			ob = onBranch(ctx, dir, f.Commit)
			branchOf[f.Commit] = ob
		}
		// A value inside an archive is compressed in the archive's bytes:
		// searching them proves nothing, and its lines are the member's.
		// captureCtx settles in_head by comparing the archive's blob ids.
		member := archiveMember(f.Extra)
		inHead := -1
		if f.File != "" && headOK {
			h, ok := heads[f.File]
			if !ok {
				h = readHeadFile(ctx, dir, f.File)
				heads[f.File] = h
			}
			switch {
			case h.missing:
				inHead = 0
			case h.unknown, member:
			case bytes.Contains(h.body, []byte(f.Secret)) || (f.Match != "" && !strings.HasSuffix(f.Match, "…") && bytes.Contains(h.body, []byte(f.Match))):
				inHead = 1
			default:
				inHead = 0
			}
		}
		ctxPath := ""
		if f.Commit != "" && f.File != "" && !member && written[f.SecretHash] < maxContextPerSecret {
			if p, err := writeContext(ctx, env, dir, e, f); err == nil {
				ctxPath = p
				written[f.SecretHash]++
			}
		}
		if err := env.Store.UpdateFindingLocation(f.ID, ob, inHead, ctxPath); err != nil {
			return err
		}
	}
	return nil
}

// findingExtra keeps scanner details the triage rules use, plus Kingfisher's
// Meta (original rule id, confidence, archive member, blob ids). Meta keys
// never replace decoder or raw_v2.
func findingExtra(f scan.Finding) string {
	if f.Decoder == "" && f.RawV2 == "" && len(f.Meta) == 0 {
		return ""
	}
	m := make(map[string]string, len(f.Meta)+2)
	for k, v := range f.Meta {
		m[k] = v
	}
	m["decoder"], m["raw_v2"] = f.Decoder, f.RawV2
	b, _ := json.Marshal(m)
	return string(b)
}

// maxBlobBytes bounds how much of one file is read for HEAD checks and context.
const maxBlobBytes = 8 << 20

// blobSize returns the size of rev:path, or -1 if it does not exist.
func blobSize(ctx context.Context, dir, spec string) int64 {
	b, err := gitCmd(ctx, dir, "cat-file", "-s", spec).Output()
	if err != nil {
		return -1
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return -1
	}
	return n
}

// readHeadFile reads a file's HEAD version. missing means the HEAD tree has no
// blob at that path (in_head 0). unknown means it has one that cannot be read:
// too big, or not local in a partial mirror, where it is never fetched.
func readHeadFile(ctx context.Context, dir, file string) (h struct {
	body    []byte
	missing bool
	unknown bool
}) {
	oid, found, err := headBlobID(ctx, dir, file)
	switch {
	case err != nil:
		h.unknown = true
		return h
	case !found:
		h.missing = true
		return h
	}
	n := blobSize(ctx, dir, oid)
	switch {
	case n < 0 || n > maxBlobBytes:
		h.unknown = true
	default:
		b, err := gitCmd(ctx, dir, "cat-file", "blob", oid).Output()
		if err != nil {
			h.unknown = true
		}
		h.body = b
	}
	return h
}

// headBlobID returns the blob id at HEAD:file from the trees alone (no blob is
// read). found is false when the path is absent or not a file.
func headBlobID(ctx context.Context, dir, file string) (oid string, found bool, err error) {
	b, err := gitCmd(ctx, dir, "--literal-pathspecs", "ls-tree", "-z", "HEAD", "--", file).Output()
	if err != nil {
		return "", false, fmt.Errorf("ls-tree HEAD: %w", err)
	}
	for _, e := range parseLsTree(b) {
		if e.Path == file && e.Type == "blob" {
			return e.OID, true, nil
		}
	}
	return "", false, nil
}

// fetchedAuthors keeps the allowed addresses whose blobs the authors mirror
// fetched (mirror_authors). An address allowed later is scanned once
// code_mirror has fetched for it: allowAuthor re-queued that job.
func fetchedAuthors(allowed map[string]bool, mirrorAuthors any) map[string]bool {
	out := map[string]bool{}
	for a := range allowed {
		if inList(mirrorAuthors, a) {
			out[a] = true
		}
	}
	return out
}

// scanAuthorsMirror runs gitleaks over the allowed authors' commits of an
// authors mirror whose blobs are local. With the commit or byte cap hit, that
// is fewer than the author filter selects, and gitleaks scans a cap repo that
// exposes only those. The caller holds the mirror lock.
func scanAuthorsMirror(ctx context.Context, env *engine.Env, e store.Entity, bin, dir, work string, authors []string) ([]scan.Finding, error) {
	if len(authors) == 0 {
		return nil, nil
	}
	scanned := -1
	if n, ok := e.Data["authors_scanned"].(float64); ok {
		scanned = int(n)
	}
	target, n, cleanup, err := authorsScanDir(ctx, dir, work, authors, scanned)
	defer cleanup()
	if err != nil {
		return nil, fmt.Errorf("author-only scan: %w", err)
	}
	if target == "" {
		env.Log.Info("scan: no local author commits", "repo", e.Key)
		return nil, nil
	}
	env.Log.Debug("scan: author-only mirror", "repo", e.Key, "commits", n, "capped", target != dir)
	if err := checkDiffsReadable(ctx, target, authors); err != nil {
		return nil, fmt.Errorf("author-only scan: %w", err)
	}
	return scan.Gitleaks(ctx, bin, target, work, authors)
}

// trufflehogNoteMu serializes the read-count-write of the TruffleHog note.
var trufflehogNoteMu sync.Mutex

// thNoteSkipped is the run-level coverage line for the third-party repos
// TruffleHog leaves to gitleaks.
const thNoteSkipped = "trufflehog not run"

// noteTrufflehogSkipped writes the one coverage line for the author-only
// mirrors TruffleHog does not scan: it cannot limit a scan to the company's
// authors, and only their blobs are local. Nothing is written when TruffleHog
// is off or not installed: its own gaps say so.
func noteTrufflehogSkipped(env *engine.Env) {
	const tool = "trufflehog"
	if !env.Run.Config.SourceEnabled(tool) {
		return
	}
	if _, err := scan.Find(tool, "MUNCHER_TRUFFLEHOG"); err != nil {
		return
	}
	trufflehogNoteMu.Lock()
	defer trufflehogNoteMu.Unlock()
	repos, err := env.Store.Entities(KRepo)
	if err != nil {
		env.Log.Error("count repos trufflehog skips", "err", err)
		return
	}
	partial := 0
	for _, r := range repos {
		if str(r.Data, "mirror") == mirrorAuthorsState {
			partial++
		}
	}
	job := Scanner{Tool: tool}.Name()
	if err := env.Store.ClearJobGaps(job, -1, thNoteSkipped); err != nil {
		env.Log.Error("clear run note", "note", thNoteSkipped, "err", err)
		return
	}
	if partial == 0 {
		return
	}
	reason := fmt.Sprintf("%d author-only mirrors (work_email_commits repos) are scanned by gitleaks only: TruffleHog cannot limit a scan to the company's authors", partial)
	if err := env.Store.AddGap(job, "run:"+thNoteSkipped, reason); err != nil {
		env.Log.Error("record run note", "note", thNoteSkipped, "err", err)
	}
}

func writeContext(ctx context.Context, env *engine.Env, dir string, e store.Entity, f store.Finding) (string, error) {
	if n := blobSize(ctx, dir, f.Commit+":"+f.File); n < 0 || n > maxBlobBytes {
		return "", fmt.Errorf("blob missing or over %d bytes", maxBlobBytes)
	}
	b, err := gitCmd(ctx, dir, "cat-file", "blob", f.Commit+":"+f.File).Output()
	if err != nil {
		return "", err
	}
	lines := strings.Split(string(b), "\n")
	line := f.Line
	if line <= 0 || line > len(lines) {
		for i, l := range lines {
			if strings.Contains(l, f.Secret) {
				line = i + 1
				break
			}
		}
	}
	if line <= 0 {
		line = 1
	}
	from, to := max(1, line-contextLines), min(len(lines), line+contextLines)
	var sb strings.Builder
	fmt.Fprintf(&sb, "# repo: %s (%s)\n# commit: %s\n# file: %s\n# line: %d\n# rule: %s (%s)\n# author: %s <%s> %s\n\n",
		e.Label, e.Platform, f.Commit, f.File, line, f.Rule, f.Scanner, f.Author, f.Email, f.Date)
	for i := from; i <= to; i++ {
		mark := "  "
		if i == line {
			mark = "> "
		}
		fmt.Fprintf(&sb, "%s%5d  %s\n", mark, i, lines[i-1])
	}
	fileTag := scan.Hash(f.File)[:8] // same commit and line in two files must not collide
	name := strings.NewReplacer("/", "_", ":", "_", "#", "_").Replace(e.Key) + "__" + shortSHA(f.Commit) + "__" + fileTag + "__" + strconv.Itoa(line) + ".txt"
	p := filepath.Join(env.Run.Path, "findings", f.SecretHash[:12], name)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return "", err
	}
	return p, os.WriteFile(p, []byte(sb.String()), 0o600)
}

func shortSHA(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}
