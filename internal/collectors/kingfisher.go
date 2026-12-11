package collectors

// Kingfisher is the third secret scanner (internal/scan/kingfisher.go). This
// file holds what only Kingfisher needs: its registration, the once-per-run
// rule cache, and the fix-ups that make its findings look like the other
// scanners' (author date and identity from the commit, blob ids, archive
// paths, unreferenced blobs).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// kfTool is the scanner name, job suffix and source of Kingfisher.
const kfTool = SrcKingfisher

// metaBlob is the blob id a finding's file has at its commit. G10 views map
// findings back to authors by it (REVIEW.md C17: Kingfisher reports no blob id).
const metaBlob = "blob"

func init() { register(Scanner{Tool: kfTool}) }

// reObjectID is a full SHA-1 or SHA-256 object id.
var reObjectID = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// kfRun is the per-run Kingfisher state. Runs are told apart by their
// directory, so tests with several run directories in one process do not
// share a cache.
type kfRun struct {
	warm     sync.Once
	cacheDir string // "" when the warm-up failed: each scan compiles its own rules
	noteMu   sync.Mutex
}

var kfRuns sync.Map // run path -> *kfRun

func kfState(env *engine.Env) *kfRun {
	v, _ := kfRuns.LoadOrStore(env.Run.Path, &kfRun{})
	return v.(*kfRun)
}

// Run-level notes are gaps with no entity. Their subjects contain a space, which
// no repo key has, so the engine's per-job gap cleanup never removes them.
const (
	kfNoteCache   = "kingfisher rule cache"
	kfNoteSkipped = "kingfisher not run"
)

// setRunNote replaces the run-level gap named key with reason ("" removes it).
func setRunNote(env *engine.Env, key, reason string) {
	// entity_id -1 matches no job: only the run-level row with this subject goes.
	if err := env.Store.ClearJobGaps(scannerJob(kfTool), -1, key); err != nil {
		env.Log.Error("clear run note", "note", key, "err", err)
		return
	}
	if reason == "" {
		return
	}
	if err := env.Store.AddGap(scannerJob(kfTool), "run:"+key, reason); err != nil {
		env.Log.Error("record run note", "note", key, "err", err)
	}
}

func scannerJob(tool string) string { return Scanner{Tool: tool}.Name() }

// kfCacheDir warms the rule cache once per run and returns the directory scans
// should use. A failed warm-up is a gap, not an error, and the scans then get
// no cache dir: whether parallel processes may write one cache safely is
// unverified (kingfisher SPEC 10), and only the warm-up writes it otherwise.
func kfCacheDir(ctx context.Context, env *engine.Env, bin string) string {
	st := kfState(env)
	st.warm.Do(func() {
		base := filepath.Join(env.Run.Path, "work", "scan")
		dir := filepath.Join(base, "kingfisher-cache")
		work := filepath.Join(base, kfTool)
		err := os.MkdirAll(work, 0o750)
		if err == nil {
			err = scan.WarmKingfisher(ctx, bin, work, dir)
		}
		if err != nil {
			setRunNote(env, kfNoteCache, "rule cache warm-up failed, every scan compiles the rules itself (about 7 s of CPU each): "+err.Error())
			return
		}
		setRunNote(env, kfNoteCache, "")
		st.cacheDir = dir
	})
	return st.cacheDir
}

// noteSkipped writes the one coverage line for the repos Kingfisher leaves to
// the other scanners: third-party repos (it cannot limit a scan to some
// authors) and mirrors that are not full (G10 partial mirrors).
func noteSkipped(env *engine.Env) {
	st := kfState(env)
	st.noteMu.Lock()
	defer st.noteMu.Unlock()
	repos, err := env.Store.Entities(KRepo)
	if err != nil {
		env.Log.Error("count repos kingfisher skips", "err", err)
		return
	}
	workEmail, partial := 0, 0
	for _, r := range repos {
		m := str(r.Data, "mirror")
		switch {
		case m != "full" && m != "authors":
			// Not mirrored at all: no scanner reads it, and the mirror's own gap says why.
		case RepoScope(r) == ScopeWorkEmail:
			workEmail++
		case m == "authors":
			partial++
		}
	}
	reason := ""
	if workEmail+partial > 0 {
		reason = fmt.Sprintf("%d work_email_commits repos and %d partial (authors) mirrors are not scanned by Kingfisher (it cannot limit a scan to the company's authors and needs a full mirror)", workEmail, partial)
	}
	setRunNote(env, kfNoteSkipped, reason)
}

// kfWanted reports whether Kingfisher runs in this invocation: its source is
// on and its binary is found. Without it the per-job gaps already say why.
func kfWanted(env *engine.Env) bool {
	if !env.Run.Config.SourceEnabled(kfTool) {
		return false
	}
	_, err := scan.Find(kfTool, "MUNCHER_KINGFISHER")
	return err == nil
}

// runKingfisher scans one full mirror and returns findings ready to store.
// The caller holds the mirror lock.
func runKingfisher(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out, bin, dir, work, cacheDir string) ([]scan.Finding, error) {
	// Accepts already refuses these: fail closed if a caller skipped it.
	if RepoScope(e) == ScopeWorkEmail || str(e.Data, "mirror") != "full" {
		return nil, fmt.Errorf("kingfisher refuses %s mirror of a %s repo", str(e.Data, "mirror"), RepoScope(e))
	}
	fs, err := scan.Kingfisher(ctx, bin, dir, work, cacheDir)
	switch {
	case errors.Is(err, scan.ErrPartial):
		out.Gap("repo:"+e.Platform+":"+e.Key, "kingfisher partial scan, findings kept: "+err.Error())
	case err != nil:
		// ErrValidated and ErrPartialClone come with no findings: the job
		// fails with the reason as its gap.
		return nil, err
	}
	fs, dropped := dropUnreferenced(e, fs)
	st, err := kfFixup(ctx, dir, fs)
	if err != nil {
		return nil, err
	}
	env.Log.Info("kingfisher", "repo", e.Key, "unreferenced_blobs_dropped", dropped,
		"no_commit_info", st.noCommit, "path_not_at_commit", st.unresolved, "archive_resplit", st.resplit)
	return fs, nil
}

// dropUnreferenced removes findings in blobs no commit references unless the
// repo is the company's own: elsewhere there is no author to put in scope.
func dropUnreferenced(e store.Entity, fs []scan.Finding) ([]scan.Finding, int) {
	if RepoScope(e) == ScopeCompany {
		return fs, 0
	}
	kept := fs[:0]
	for _, f := range fs {
		if f.Commit == "" {
			continue
		}
		kept = append(kept, f)
	}
	return kept, len(fs) - len(kept)
}

// kfStats counts the findings the fix-up could not complete. They are kept.
type kfStats struct {
	noCommit   int // the commit is not in the mirror: Kingfisher's day-only date stays
	unresolved int // the path does not exist at the commit: no blob id, no context
	resplit    int // an archive path re-split after checking the commit tree
}

// kfFixup gives Kingfisher findings what the other scanners report: the full
// author date and the author from the commit (Kingfisher has a day-only
// committer date), and the blob id of the file at the commit.
func kfFixup(ctx context.Context, dir string, fs []scan.Finding) (kfStats, error) {
	var st kfStats
	idents, err := commitIdents(ctx, dir, fs)
	if err != nil {
		return st, err
	}
	for i := range fs {
		f := &fs[i]
		if f.Commit == "" {
			continue
		}
		id, ok := idents[f.Commit]
		if !ok {
			st.noCommit++
			continue
		}
		f.Date, f.Author, f.Email = id.date, id.name, id.email
		delete(f.Meta, scan.MetaKFDate)
	}
	resolveBlobs(ctx, dir, fs, &st)
	return st, nil
}

type commitIdent struct{ date, name, email string }

// commitIdents reads the author of every distinct commit in fs with one git
// call. Commits the mirror lacks are absent from the map.
func commitIdents(ctx context.Context, dir string, fs []scan.Finding) (map[string]commitIdent, error) {
	var stdin strings.Builder
	seen := map[string]bool{}
	for _, f := range fs {
		// Only hex ids go on stdin: "git log --stdin" reads "--" lines as options.
		if reObjectID.MatchString(f.Commit) && !seen[f.Commit] {
			seen[f.Commit] = true
			stdin.WriteString(f.Commit + "\n")
		}
	}
	out := map[string]commitIdent{}
	if len(seen) == 0 {
		return out, nil
	}
	// Unit separators between fields: a name may hold any printable character.
	cmd := gitCmd(ctx, dir, "log", "--no-walk=unsorted", "--ignore-missing", "--stdin", "--format=%H%x1f%aI%x1f%ae%x1f%an")
	cmd.Stdin = strings.NewReader(stdin.String())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("kingfisher author dates: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	for _, l := range strings.Split(string(b), "\n") {
		p := strings.SplitN(l, "\x1f", 4)
		if len(p) == 4 && seen[p[0]] && p[1] != "" {
			out[p[0]] = commitIdent{date: p[1], email: strings.ToLower(strings.TrimSpace(p[2])), name: p[3]}
		}
	}
	return out, nil
}

// resolveBlobs sets Meta[blob] to the blob id of File at Commit. An archive
// path that does not resolve is re-split: scan.archiveOuter cuts at the first
// "!" after an archive extension, so a plain file or directory whose name has
// a "!" can come back cut in the wrong place.
func resolveBlobs(ctx context.Context, dir string, fs []scan.Finding, st *kfStats) {
	var idx []int
	var specs []string
	for i, f := range fs {
		if reObjectID.MatchString(f.Commit) && f.File != "" {
			idx = append(idx, i)
			specs = append(specs, f.Commit+":"+f.File)
		}
	}
	ids := blobIDs(ctx, dir, specs)
	type alt struct {
		i    int
		file string
	}
	var alts []alt
	var altSpecs []string
	for n, i := range idx {
		if ids[n] != "" {
			fs[i].Meta = withMeta(fs[i].Meta, metaBlob, ids[n])
			continue
		}
		for _, p := range splitCandidates(fs[i].Meta[scan.MetaKFMember], fs[i].File) {
			alts = append(alts, alt{i, p})
			altSpecs = append(altSpecs, fs[i].Commit+":"+p)
		}
	}
	altIDs := blobIDs(ctx, dir, altSpecs)
	done := map[int]bool{}
	for n, a := range alts {
		if done[a.i] || altIDs[n] == "" {
			continue
		}
		done[a.i] = true
		f := &fs[a.i]
		if a.file == f.Meta[scan.MetaKFMember] {
			delete(f.Meta, scan.MetaKFMember) // a plain file with "!" in its name
		}
		f.File = a.file
		f.Meta[metaBlob] = altIDs[n]
		st.resplit++
	}
	for _, i := range idx {
		if fs[i].Meta[metaBlob] == "" {
			st.unresolved++
		}
	}
}

// splitCandidates lists the other readings of an archive member path, the
// whole path first (no archive at all), then every "!" prefix except the
// one already tried.
func splitCandidates(member, tried string) []string {
	if member == "" {
		return nil
	}
	out := []string{member}
	for i := 0; i < len(member); i++ {
		if member[i] == '!' && i > 0 && member[:i] != tried {
			out = append(out, member[:i])
		}
	}
	return out
}

func withMeta(m map[string]string, k, v string) map[string]string {
	if m == nil {
		m = map[string]string{}
	}
	m[k] = v
	return m
}

// blobIDs resolves "<commit>:<path>" specs to blob ids with one cat-file call.
// NUL-delimited input keeps a newline in a path from shifting the answers.
// An entry is "" when the spec does not name a blob or git failed: the
// findings are kept either way.
func blobIDs(ctx context.Context, dir string, specs []string) []string {
	ids := make([]string, len(specs))
	// A NUL cannot be in a git path, but an archive member name can hold
	// one. Sent as is, it would split into two records and void the batch.
	var sent []int
	var stdin strings.Builder
	for n, s := range specs {
		if !strings.ContainsRune(s, 0) {
			sent = append(sent, n)
			stdin.WriteString(s + "\x00")
		}
	}
	if len(sent) == 0 {
		return ids
	}
	cmd := gitCmd(ctx, dir, "cat-file", "-Z", "--batch-check=%(objectname) %(objecttype)")
	cmd.Stdin = strings.NewReader(stdin.String())
	b, err := cmd.Output()
	if err != nil {
		return ids
	}
	recs := strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")
	if len(recs) != len(sent) {
		return ids // misaligned answers would attach wrong ids: trust none
	}
	for n, r := range recs {
		if oid, typ, ok := strings.Cut(r, " "); ok && typ == "blob" && reObjectID.MatchString(oid) {
			ids[sent[n]] = oid
		}
	}
	return ids
}

// archiveMember reports whether a stored finding is inside an archive (its
// File is the archive). Its line and value belong to the member, not to the
// archive's bytes.
func archiveMember(extra string) bool {
	return strings.Contains(extra, `"`+scan.MetaKFMember+`"`)
}
