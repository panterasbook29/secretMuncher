package collectors

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/locctx"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Context capture: the triage context (locctx.Ctx, finding.ctx) of each
// finding, computed from the blob at the finding's commit and the listing of
// its directory there. It only reads the mirror (gitCmd sets
// GIT_NO_LAZY_FETCH, so a missing object is never fetched).

const (
	siblingMaxBytes = 256 << 10 // sibling files read for keygen scripts and certificates
	smallCacheBytes = 64 << 20  // cache of sibling file contents
	maxTreeCache    = 4096      // directory listings kept
)

// treeEntry is one line of git ls-tree -l.
type treeEntry struct {
	typ, oid string
	size     int64
}

type gitTree struct {
	names   []string
	entries map[string]treeEntry
}

// ctxReader reads one mirror with caches, for the findings of one repo.
type ctxReader struct {
	ctx       context.Context
	dir       string
	trees     map[string]*gitTree // "rev:dir" -> listing; nil = no such tree
	small     map[string][]byte   // blob id -> content
	smallSize int
	parentDir string          // mirror of the fork's parent, "" if none
	inParent  map[string]bool // commit -> exists in the parent mirror
}

func newCtxReader(ctx context.Context, dir string) *ctxReader {
	return &ctxReader{ctx: ctx, dir: dir, trees: map[string]*gitTree{}, small: map[string][]byte{}, inParent: map[string]bool{}}
}

// tree lists directory dir ("" = root) at rev, nil when it does not exist.
func (r *ctxReader) tree(rev, dir string) *gitTree {
	key := rev + ":" + dir
	if t, ok := r.trees[key]; ok {
		return t
	}
	if len(r.trees) >= maxTreeCache {
		r.trees = map[string]*gitTree{}
	}
	var t *gitTree
	if b, err := gitCmd(r.ctx, r.dir, "ls-tree", "-z", "-l", key).Output(); err == nil {
		t = &gitTree{entries: map[string]treeEntry{}}
		for _, rec := range strings.Split(string(b), "\x00") {
			meta, name, ok := strings.Cut(rec, "\t")
			f := strings.Fields(meta)
			if !ok || len(f) < 4 {
				continue
			}
			size, err := strconv.ParseInt(f[3], 10, 64) // "-" for trees and submodules
			if err != nil && f[1] == "blob" {
				// git prints BAD for a blob that is not local (a partial
				// mirror): its size, and so its content, is unknown.
				size = -1
			}
			t.names = append(t.names, name)
			t.entries[name] = treeEntry{typ: f[1], oid: f[2], size: size}
		}
	}
	r.trees[key] = t
	return t
}

// entry returns the tree entry of a repo-relative path at rev.
func (r *ctxReader) entry(rev, file string) (treeEntry, bool) {
	dir, base := splitPath(file)
	t := r.tree(rev, dir)
	if t == nil {
		return treeEntry{}, false
	}
	e, ok := t.entries[base]
	return e, ok
}

func (r *ctxReader) blob(oid string) ([]byte, error) {
	b, err := gitCmd(r.ctx, r.dir, "cat-file", "blob", oid).Output()
	if err != nil {
		return nil, err
	}
	if b == nil {
		b = []byte{} // an empty file, not an unknown one
	}
	return b, nil
}

// sibling reads small files in dir at rev, by name.
func (r *ctxReader) sibling(rev, dir string) func(string) ([]byte, bool) {
	return func(name string) ([]byte, bool) {
		t := r.tree(rev, dir)
		if t == nil {
			return nil, false
		}
		e, ok := t.entries[name]
		// A sibling that is not local cannot be read here and is never
		// fetched. locctx has no "unknown" answer, so it reads as absent.
		if !ok || e.typ != "blob" || e.size < 0 || e.size > siblingMaxBytes {
			return nil, false
		}
		if b, ok := r.small[e.oid]; ok {
			return b, true
		}
		b, err := r.blob(e.oid)
		if err != nil {
			return nil, false
		}
		if r.smallSize+len(b) > smallCacheBytes {
			r.small, r.smallSize = map[string][]byte{}, 0
		}
		r.small[e.oid] = b
		r.smallSize += len(b)
		return b, true
	}
}

func (r *ctxReader) names(rev, dir string) []string {
	if t := r.tree(rev, dir); t != nil {
		return t.names
	}
	return nil
}

var reLicenseFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice)`)

// hasLicense reports LICENSE*, LICENCE*, COPYING* or NOTICE* in a directory at rev.
func (r *ctxReader) hasLicense(rev string) func(string) bool {
	return func(dir string) bool {
		for _, n := range r.names(rev, dir) {
			if reLicenseFile.MatchString(n) {
				return true
			}
		}
		return false
	}
}

// commitInParent reports whether a commit exists in the parent's mirror.
func (r *ctxReader) commitInParent(commit string) bool {
	v, ok := r.inParent[commit]
	if !ok {
		v = hasCommit(r.ctx, r.parentDir, commit)
		r.inParent[commit] = v
	}
	return v
}

func splitPath(file string) (dir, base string) {
	dir, base = path.Split(file)
	return strings.TrimSuffix(dir, "/"), base
}

// reRev accepts full or abbreviated SHA-1/SHA-256 object names only.
var reRev = regexp.MustCompile(`^[0-9a-f]{7,64}$`)

// pemRules are the private key rules whose swallowed BEGIN markers are rescued.
var pemRules = map[string]bool{"private-key": true, "PrivateKey": true}

// parentMirror returns the mirror of a fork's parent repo when that repo has
// a full mirror, else "".
func parentMirror(env *engine.Env, e store.Entity) string {
	parent := str(e.Data, "parent")
	if parent == "" {
		return ""
	}
	id, err := env.Store.Lookup(KRepo, e.Platform, strings.ToLower(parent))
	if err != nil || id == 0 {
		return ""
	}
	pe, err := env.Store.Entity(id)
	if err != nil || str(pe.Data, "mirror") != "full" {
		return ""
	}
	return mirrorDir(env, pe)
}

// mirrorDir returns the bare mirror of a repo on disk: its stored
// mirror_path, else where MirrorPath puts it in this run directory (a run
// directory that was moved), "" when neither exists.
func mirrorDir(env *engine.Env, e store.Entity) string {
	cands := []string{str(e.Data, "mirror_path")}
	if env != nil {
		if p, err := MirrorPath(env, e.Platform, e.Key); err == nil {
			cands = append(cands, p)
		}
	}
	for _, c := range cands {
		if isBareRepo(c) {
			return c
		}
	}
	return ""
}

func isBareRepo(dir string) bool {
	if dir == "" {
		return false
	}
	st, err := os.Stat(filepath.Join(dir, "HEAD"))
	return err == nil && !st.IsDir()
}

// captureCtx computes the context of every finding in fs that has none and
// stores it, with in_head 1 when the blob is unchanged at HEAD where the HEAD
// bytes cannot be searched for the value (R31: binaries, UTF-16, decoded
// values). A private key whose match ended at the next block's BEGIN marker
// gets the key block after it as an extra finding (R9 rescue). It returns how
// many findings it added.
func captureCtx(ctx context.Context, env *engine.Env, e store.Entity, fs []store.Finding) (int, error) {
	type item struct {
		f     store.Finding
		state string // "", locctx.KindMissing or locctx.KindTooBig
		oid   string
	}
	var items []item
	for _, f := range fs {
		if f.Ctx == "" {
			items = append(items, item{f: f})
		}
	}
	if len(items) == 0 {
		return 0, nil
	}
	dir := str(e.Data, "mirror_path")
	if !isBareRepo(dir) {
		return 0, fmt.Errorf("no mirror at %q", dir)
	}
	r := newCtxReader(ctx, dir)
	r.parentDir = parentMirror(env, e)
	headOK := gitCmd(ctx, dir, "rev-parse", "--verify", "--quiet", "HEAD^{commit}").Run() == nil
	for i := range items {
		f := &items[i].f
		en, ok := treeEntry{}, false
		if f.File != "" && reRev.MatchString(f.Commit) {
			en, ok = r.entry(f.Commit, f.File)
		}
		switch {
		case !ok || en.typ != "blob":
			items[i].state = locctx.KindMissing
		case en.size > maxBlobBytes || en.size < 0:
			// Not read: too big, or not local in a partial mirror (unknown,
			// not missing). The id still serves R31.
			items[i].state, items[i].oid = locctx.KindTooBig, en.oid
		default:
			items[i].oid = en.oid
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	// Each blob is read and decoded once, however many findings it holds.
	sort.SliceStable(items, func(a, b int) bool { return items[a].oid < items[b].oid })
	var doc *locctx.Doc
	docOID, added := "", 0
	// The HEAD version of the current file, read once for all its findings.
	var headRaw []byte
	headOID, headText := "", ""
	for _, it := range items {
		f := it.f
		dir, _ := splitPath(f.File)
		in := locctx.Input{
			File: f.File, Value: f.Secret, Match: f.Match, Line: f.Line,
			Sibling: r.sibling(f.Commit, dir), SiblingNames: r.names(f.Commit, dir), HasLicense: r.hasLicense(f.Commit),
			Missing: it.state == locctx.KindMissing, TooBig: it.state == locctx.KindTooBig,
		}
		if it.state == "" && it.oid != docOID {
			b, err := r.blob(it.oid)
			if err != nil {
				if ctx.Err() != nil {
					return added, ctx.Err()
				}
				doc, docOID = nil, ""
				in.Missing = true
			} else {
				doc, docOID = locctx.NewDoc(b), it.oid
			}
		}
		var c locctx.Ctx
		if it.state == "" && doc != nil && docOID == it.oid {
			c = doc.Compute(in)
		} else {
			c = locctx.Compute(in)
		}
		// R31: the same blob at HEAD:path proves the value is still there.
		// locateBranches searched the HEAD bytes for it, which cannot work
		// for archives and other binaries, nor for UTF-16 text or a value
		// the scanner decoded; equal blob ids settle those (in_head 1).
		// Otherwise in_head keeps what locateBranches found.
		inHead := -2 // unchanged
		if it.oid != "" && headOK && (c.Kind == locctx.KindBinary || c.Kind == locctx.KindUTF16 || !c.Literal) {
			h, ok := r.entry("HEAD", f.File)
			same := ok && h.oid == it.oid
			if c.Kind == locctx.KindBinary {
				c.BlobInHead = &same
			}
			switch {
			case same:
				inHead = 1
			case !ok:
				inHead = 0 // the file is gone at HEAD
			case c.Kind != locctx.KindBinary:
				// The file changed since: search HEAD as raw bytes (what
				// locateBranches did), as decoded text (UTF-16), and for a
				// value the scanner decoded, as its base64 encodings. Never
				// worse than the raw search; unknown when HEAD is unreadable.
				inHead = -1
				if h.size >= 0 && h.size <= maxBlobBytes {
					if h.oid != headOID {
						headOID, headRaw, headText = "", nil, ""
						if b, err := r.blob(h.oid); err == nil {
							headOID, headRaw, headText = h.oid, b, locctx.NewDoc(b).Text()
						}
					}
					if headOID == h.oid {
						switch {
						case valueInHead(headRaw, headText, f.Secret, f.Match, !c.Literal):
							inHead = 1
						case c.Literal:
							inHead = 0
						}
					}
				}
			}
		}
		if r.parentDir != "" && reRev.MatchString(f.Commit) {
			up := r.commitInParent(f.Commit)
			c.InParent = &up
		}
		if err := ctx.Err(); err != nil {
			return added, err
		}
		// The rescued key is stored before the marker's context: the marker
		// is noise once it has context, and only rows without context are
		// revisited, so the other order could lose the key on a crash.
		// AddFinding ignores duplicates, so a retry is harmless.
		if pemRules[f.Rule] && c.PEMAfterKey != nil && *c.PEMAfterKey && doc != nil && docOID == it.oid {
			if block, line := doc.RescuedPEM(in); block != "" {
				isNew, err := env.Store.AddFinding(store.Finding{
					RepoID: f.RepoID, Scanner: f.Scanner, Rule: f.Rule, SecretHash: scan.Hash(block), Secret: block,
					File: f.File, Commit: f.Commit, Author: f.Author, Email: f.Email, Date: f.Date, Line: line,
					OnBranch: -1, InHead: -1, Extra: rescuedExtra(f),
				})
				if err != nil {
					return added, err
				}
				if isNew {
					added++
				}
			}
		}
		if err := env.Store.UpdateFindingCtx(f.ID, locctx.Marshal(c), inHead); err != nil {
			return added, err
		}
	}
	return added, nil
}

// valueInHead reports a value in a file's HEAD version: in the raw bytes or
// the decoded text, the scanner's match in the raw bytes, and for a value the
// scanner decoded, any of its base64 encodings (standard or URL alphabet, at
// the three byte alignments).
func valueInHead(raw []byte, text, secret, match string, decoded bool) bool {
	v := strings.TrimSpace(secret)
	if v == "" {
		return false
	}
	if strings.Contains(text, v) || bytes.Contains(raw, []byte(v)) {
		return true
	}
	if match != "" && !strings.HasSuffix(match, "…") && bytes.Contains(raw, []byte(match)) {
		return true
	}
	if !decoded || len(v) < 6 {
		return false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		for k := 0; k < 3; k++ {
			if n := b64Core(enc, v, k); len(n) >= 8 && bytes.Contains(raw, []byte(n)) {
				return true
			}
		}
	}
	return false
}

// b64Core is the part of the base64 encoding of value that does not depend on
// the bytes around it, when value starts k bytes into a 3-byte group.
func b64Core(enc *base64.Encoding, value string, k int) string {
	e := strings.TrimRight(enc.EncodeToString(append(make([]byte, k), value...)), "=")
	lead := []int{0, 2, 3}[k] // characters that mix in the padding bytes
	if (k+len(value))%3 != 0 {
		e = e[:len(e)-1] // the last character mixes in the next byte
	}
	if len(e) <= lead {
		return ""
	}
	return e[lead:]
}

// BackfillCtx computes the triage context of findings that have none (runs
// scanned before context capture existed, or an interrupted capture), for
// every repo with a full or author-only mirror on disk, under the repo's
// mirror lock (an author-only mirror is read without fetching). It
// also records, for forks whose parent was mirrored after the fork's
// findings got their context, whether each finding's commit is in the parent.
func BackfillCtx(ctx context.Context, env *engine.Env) error {
	log := env.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	fs, err := env.Store.Findings(0)
	if err != nil {
		return err
	}
	need := map[int64]int{}
	byRepo := map[int64][]store.Finding{}
	for _, f := range fs {
		if f.Ctx == "" {
			need[f.RepoID]++
		} else {
			byRepo[f.RepoID] = append(byRepo[f.RepoID], f)
		}
	}
	ids := make([]int64, 0, len(need))
	for id := range need {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(a, b int) bool { return ids[a] < ids[b] })
	done, todo := 0, 0
	for _, n := range need {
		todo += n
	}
	if todo > 0 {
		log.Info("finding context backfill", "findings", todo, "repos", len(ids))
	}
	for i, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		e, err := env.Store.Entity(id)
		if err != nil {
			return err
		}
		dir := mirrorDir(env, e)
		if !holdsWork(str(e.Data, "mirror")) || dir == "" {
			log.Debug("finding context: no mirror", "repo", e.Key, "findings", need[id])
			continue
		}
		data := make(map[string]any, len(e.Data))
		for k, v := range e.Data {
			data[k] = v
		}
		data["mirror_path"] = dir
		e.Data = data
		unlock := lockMirror(dir) // the directory read, also when the stored path moved
		err = locateFindings(ctx, env, e)
		unlock()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Warn("finding context", "repo", e.Key, "err", err)
			continue
		}
		done += need[id]
		log.Info("finding context", "repo", e.Key, "findings", need[id], "done", done, "of", todo, "repo_n", i+1, "repos", len(ids))
	}
	return refreshInParent(ctx, env, byRepo, log)
}

// refreshInParent fills Ctx.InParent for fork findings whose context was
// captured before the parent repo was mirrored.
func refreshInParent(ctx context.Context, env *engine.Env, byRepo map[int64][]store.Finding, log *slog.Logger) error {
	ids := make([]int64, 0, len(byRepo))
	for id := range byRepo {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(a, b int) bool { return ids[a] < ids[b] })
	for _, id := range ids {
		e, err := env.Store.Entity(id)
		if err != nil {
			return err
		}
		pdir := parentMirror(env, e)
		if pdir == "" {
			continue
		}
		r := newCtxReader(ctx, "")
		r.parentDir = pdir
		n := 0
		for _, f := range byRepo[id] {
			c := locctx.Parse(f.Ctx)
			if c == nil || c.InParent != nil || !reRev.MatchString(f.Commit) {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			up := r.commitInParent(f.Commit)
			c.InParent = &up
			if err := env.Store.UpdateFindingCtx(f.ID, locctx.Marshal(*c), -2); err != nil {
				return err
			}
			n++
		}
		if n > 0 {
			log.Info("finding context: fork commits checked against the parent", "repo", e.Key, "findings", n)
		}
	}
	return nil
}

// rescuedExtra is the Extra of a key rescued from finding f: where it came
// from, plus the Kingfisher rule id of f, which decides its scanner family.
func rescuedExtra(f store.Finding) string {
	keep := map[string]any{"rescued_from": strconv.FormatInt(f.ID, 10)}
	var src map[string]any
	if json.Unmarshal([]byte(f.Extra), &src) == nil {
		if v, ok := src[scan.MetaKFRule]; ok {
			keep[scan.MetaKFRule] = v
		}
	}
	b, _ := json.Marshal(keep)
	return string(b)
}
