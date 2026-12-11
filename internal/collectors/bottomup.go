package collectors

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/manifest"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/store"
	"github.com/panterasbook29/secretMuncher/internal/weblink"
)

// The bottom-up loop (bottomup SPEC Part B). git_identities reads the
// identities in every local mirror and feeds the seed-domain addresses it
// finds back into the top of the pipeline: a new address is a company address
// for commit search and Gravatar, whose repos are mirrored and read again here.
//
// Why the loop terminates (bottomup B.6):
//  1. Every job is keyed by (collector, entity) and runs once. git_identities
//     runs again only when a repo's mirror jobs are reset (mirrorJobsFor): a
//     scope change, which only ever rises (setScope), a copy re-queue, or
//     allowAuthor adding an author that was not allowed before. The allowed
//     set of a repo only grows and is bounded by the addresses in its
//     history, so each repo is re-read a bounded number of times.
//  2. Only real seed-domain addresses create people, and that set is finite:
//     the addresses present in public git history and manifests. Each one is
//     processed once by each address collector (commit search, Gravatar).
//  3. Only addresses and their people are anchored at engine.AnchorDepth.
//     Accounts, repos and orgs reached from them use the normal depth, so
//     --max-depth still bounds the non-company fan-out, and the engine writes
//     a gap wherever it cut.
//  4. The finalizers this package adds to (OrgPromotion, SharedRepoLinks)
//     write each (entity, feature) once and return 0 when nothing changed.
//     The engine's idle-round cap bounds them anyway.
//  5. Budgets cap the expensive edges: MUNCHER_COMMIT_SEARCH_REQUESTS per
//     address, MUNCHER_MAX_MIRRORS, MUNCHER_MAX_THIRD_PARTY,
//     MUNCHER_MAX_TOTAL_GB, MUNCHER_BOTTOMUP_MAX_NEW_PER_REPO and
//     MUNCHER_BOTTOMUP_MAX_PEOPLE.
//
// TestBottomUpFixedPoint runs the engine to its fixed point on a fixture.

func init() { register(GitIdentities{}) }

// Points and features of the bottom-up harvest (bottomup B.7, CONVENTIONS
// "Evidence and points"). commit_email_on_company_domain and
// contributor_to_company_repo are reused, so a fact git_authors already
// recorded is not counted twice.
const (
	PtsTrailerAddress  = PtsRecordCompanyEmail // a typed claim by another committer
	PtsManifestAddress = PtsRecordCompanyEmail // self-declared in a manifest
	MNoreplyAlias      = 6
	MMailmapAlias      = 6

	featCommitAddress   = "commit_email_on_company_domain"
	featTrailerAddress  = "trailer_names_company_address"
	featManifestAddress = "manifest_lists_company_address"
	featNoreplyAlias    = "noreply_alias_of_work_email"
	featMailmapAlias    = "mailmap_alias_of_work_email"
	featLeadDomain      = "seen_in_commit_addresses"
	featRoleInGit       = "role_address_in_git"
	featInternalInGit   = "internal_domain_in_git_identity"
)

// Caps of the harvest. Each one that is hit writes a gap.
const (
	maxCommitsVar     = "MUNCHER_BOTTOMUP_MAX_COMMITS"
	maxIdentitiesVar  = "MUNCHER_BOTTOMUP_MAX_IDENTITIES"
	maxNewPerRepoVar  = "MUNCHER_BOTTOMUP_MAX_NEW_PER_REPO"
	maxPeopleVar      = "MUNCHER_BOTTOMUP_MAX_PEOPLE"
	maxManifestsVar   = "MUNCHER_BOTTOMUP_MAX_MANIFESTS"
	bottomupPeopleKey = "bottomup_people"
	bottomupNewKey    = "bottomup_new" // repo data: new addresses harvested from it

	maxTrailersPerCommit = 50
	maxLeadDomains       = 20
	maxGitNames          = 20
	maxManifestPaths     = 5
	maxLogRecord         = 4 << 20
)

// gitLogTimeout bounds one repo's git log. MUNCHER_MAX_REPO_MB already bounds
// the mirror itself.
var gitLogTimeout = 10 * time.Minute

// logFormat prints one commit's identities. Fields are split by 0x1f, the
// trailer values of one key by 0x1d, and commits by NUL (-z).
const logFormat = "%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%aI%x1f" +
	"%(trailers:key=Co-authored-by,valueonly,separator=%x1d)%x1f" +
	"%(trailers:key=Signed-off-by,valueonly,separator=%x1d)"

// reCommitID is a full SHA-1 or SHA-256 object id.
var reCommitID = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)

// GitIdentities harvests author, committer and trailer identities from every
// local mirror (full or G10 authors, never a synthetic artifact repo), plus
// the people named in manifests at HEAD of full mirrors. It reads commit
// objects only, so a blobless mirror is never asked for a blob, and it never
// touches the network. Seed-domain addresses become email and person entities
// anchored at engine.AnchorDepth. Off-domain identities in third-party
// history create nothing.
type GitIdentities struct{}

func (GitIdentities) Name() string { return "git_identities" }

func (GitIdentities) Accepts(_ *engine.Env, e store.Entity) bool {
	if e.Kind != KRepo || str(e.Data, "artifact") != "" || str(e.Data, "mirror_path") == "" {
		return false
	}
	m := str(e.Data, "mirror")
	return m == "full" || m == "authors"
}

func (GitIdentities) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	if err := refuseArtifact(e); err != nil {
		return err
	}
	subject := "repo:" + e.Platform + ":" + e.Key
	dir := str(e.Data, "mirror_path")
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
		out.Gap(subject, "identities not read: the mirror is missing on disk")
		return nil
	}
	own, err := repoOwnership(env, e, out)
	if err != nil {
		return err
	}
	h := newHarvest(env)
	unlock := lockMirror(dir)
	err = h.readLog(ctx, dir, own)
	if err == nil && str(e.Data, "mirror") == "full" {
		// A G10 authors mirror lacks most blobs: its manifests are not read.
		err = h.readManifests(ctx, dir)
	}
	unlock()
	if err != nil {
		return err
	}
	for _, g := range h.gaps {
		out.Gap(subject, g)
	}
	em := newIdentityEmitter(env, out, e, own)
	if err := em.emit(h); err != nil {
		return err
	}
	env.Log.Info("git identities", "repo", e.Key, "commits", h.commits, "company_addresses", em.seeds, "new", em.newCount)
	return nil
}

// ownership says which commits of a mirror belong to the repo itself: only
// those may tie an identity to an account or widen the scan scope. Inherited
// fork history and copied repos still yield addresses and people, which are
// facts, but tie nothing.
type ownership struct {
	all   bool            // every commit belongs
	ahead map[string]bool // a fork: its own commits (data.ahead_shas)
}

func (o ownership) belongs(sha string) bool { return o.all || o.ahead[sha] }

// repoOwnership classifies a repo (bottomup B.2 "Commit classification").
func repoOwnership(env *engine.Env, e store.Entity, out *engine.Out) (ownership, error) {
	subject := "repo:" + e.Platform + ":" + e.Key
	copied, err := isCopyRepo(env.Store, e)
	if err != nil {
		return ownership{}, fmt.Errorf("copy check of %s: %w", e.Key, err)
	}
	if copied {
		return ownership{}, nil
	}
	if !boolean(e.Data, "fork") {
		return ownership{all: true}, nil
	}
	list, ok := e.Data["ahead_shas"].([]any)
	if !ok {
		out.Gap(subject, "fork without its compare result: identities harvested, none tied to the repo")
		return ownership{}, nil
	}
	o := ownership{ahead: map[string]bool{}}
	for _, v := range list {
		if s, _ := v.(string); reCommitID.MatchString(s) {
			o.ahead[s] = true
		}
	}
	if n, _ := e.Data["ahead_by"].(float64); int(n) > len(o.ahead) {
		out.Gap(subject, fmt.Sprintf("fork ahead by %d: identities tied from the first %d own commits only", int(n), len(o.ahead)))
	}
	return o, nil
}

// logCommit is one commit's identities as git log prints them.
type logCommit struct {
	SHA            string
	AuthorName     string
	AuthorEmail    string
	CommitterName  string
	CommitterEmail string
	Date           string
	Trailers       []string // Co-authored-by and Signed-off-by values
}

// parseLogRecord parses one logFormat record. ok is false for a record that
// does not have the expected shape (a name holding a separator byte).
func parseLogRecord(rec string) (logCommit, bool) {
	f := strings.Split(strings.Trim(rec, "\n"), "\x1f")
	if len(f) != 8 || !reCommitID.MatchString(f[0]) {
		return logCommit{}, false
	}
	c := logCommit{SHA: f[0], AuthorName: f[1], AuthorEmail: f[2], CommitterName: f[3], CommitterEmail: f[4], Date: f[5]}
	for _, block := range f[6:] {
		for _, v := range strings.Split(block, "\x1d") {
			if v = strings.TrimSpace(v); v != "" && len(c.Trailers) < maxTrailersPerCommit {
				c.Trailers = append(c.Trailers, v)
			}
		}
	}
	return c, true
}

// parseTrailerIdent splits a trailer value ("Jane Doe <jane@acme.com>", or a
// bare address) into a display name and a normalized address.
func parseTrailerIdent(v string) (name, addr string, ok bool) {
	v = strings.TrimSpace(v)
	raw := v
	if i := strings.LastIndexByte(v, '<'); i >= 0 {
		raw = v[i+1:]
		if j := strings.IndexByte(raw, '>'); j >= 0 {
			raw = raw[:j]
		}
		name = strings.Trim(strings.TrimSpace(v[:i]), "\"'")
	}
	addr, ok = normGitAddr(raw)
	if !ok {
		return "", "", false
	}
	return name, addr, true
}

// normGitAddr is people.NormAddr, plus a trailing dot on the host stripped
// (bottomup B.0.6): "jane@acme.com." is the same mailbox written with the
// DNS root, which people.NormAddr rejects.
func normGitAddr(raw string) (string, bool) {
	if a, ok := people.NormAddr(raw); ok {
		return a, true
	}
	t := strings.TrimRight(strings.TrimSpace(raw), "\"'`>)],;”’»›")
	if s, ok := strings.CutSuffix(t, "."); ok {
		return people.NormAddr(s)
	}
	return "", false
}

// gitIdentity aggregates everything one address did in one repo.
type gitIdentity struct {
	names     map[string]int // author and committer names
	ownNames  map[string]int // names on commits that belong to the repo
	commits   int            // commits as author or committer
	own       int            // of those, commits that belong
	authored  []string       // authored commits that belong (at most maxWorkSHAs+1)
	trailers  map[string]int // names written next to the address in trailers
	trailerN  int
	manifests []string       // repository paths of manifests listing it
	manNames  map[string]int // names next to it in manifests
	mailmap   []string       // noreply aliases a .mailmap pairs it with
	first     string
	last      string
}

func newGitIdentity() *gitIdentity {
	return &gitIdentity{names: map[string]int{}, ownNames: map[string]int{}, trailers: map[string]int{}, manNames: map[string]int{}}
}

// addrClass is what an address is to the harvest.
type addrClass int

const (
	classOther   addrClass = iota // ignored, never stored
	classSeed                     // on a seed domain
	classNoreply                  // a forge's private commit address
	classLead                     // a registrable domain that looks like the company's
	classForeign                  // a host under another org's domain naming the company
)

// harvest is what one mirror says about identities.
type harvest struct {
	env       *engine.Env
	strong    []string // company tokens matched as substrings
	weak      map[string]bool
	ids       map[string]*gitIdentity
	leads     map[string]bool
	foreign   map[string]bool // only counted: client hostnames are never stored
	logins    []string        // CODEOWNERS @logins
	commits   int
	malformed int
	dropped   int // identities over MUNCHER_BOTTOMUP_MAX_IDENTITIES
	maxIDs    int
	gaps      []string
}

func newHarvest(env *engine.Env) *harvest {
	h := &harvest{env: env, weak: map[string]bool{}, ids: map[string]*gitIdentity{}, leads: map[string]bool{}, foreign: map[string]bool{},
		maxIDs: envInt(maxIdentitiesVar, 5000)}
	strong := map[string]bool{}
	for _, d := range env.Run.Config.SeedDomains() {
		if l := names.DomainLabel(d); len(l) >= 5 {
			strong[l] = true
		} else if len(l) >= 3 {
			h.weak[l] = true
		}
	}
	for _, v := range names.CompanyVariants(env.Run.Config.Company, env.Run.Config.SeedDomains()) {
		val := strings.ToLower(v.Value)
		switch {
		case !v.Slug || len(val) < 3:
		case v.Weak:
			h.weak[val] = true
		default:
			strong[val] = true
		}
	}
	h.strong = sortedSet(strong)
	return h
}

// companyLabel reports a DNS label that names the company: it contains a
// strong token, or it or one of its hyphenated parts equals a short one
// ("acme", "acme-labs", never "acmeist").
func (h *harvest) companyLabel(l string) bool {
	for _, p := range append(strings.Split(l, "-"), l) {
		if h.weak[p] {
			return true
		}
	}
	for _, t := range h.strong {
		if strings.Contains(l, t) {
			return true
		}
	}
	return false
}

// classify sorts a normalized address (bottomup B.0 and B.7).
func (h *harvest) classify(addr string) addrClass {
	if _, _, ok := noreplyLogin(addr); ok {
		return classNoreply
	}
	host := hostOf(addr)
	if h.env.Run.Config.IsSeedDomain(host) {
		return classSeed
	}
	if people.IsUnroutableHost(host) {
		return classOther // a machine-local name (laptop.local): never stored
	}
	reg := names.Registrable(host)
	if reg == "" {
		return classOther
	}
	if h.companyLabel(names.DomainLabel(reg)) {
		return classLead
	}
	if sub, ok := strings.CutSuffix(host, "."+reg); ok {
		for _, l := range strings.Split(sub, ".") {
			if h.companyLabel(l) {
				return classForeign
			}
		}
	}
	return classOther
}

// ident returns the aggregate for addr, nil once the identity cap is hit.
func (h *harvest) ident(addr string) *gitIdentity {
	if id := h.ids[addr]; id != nil {
		return id
	}
	if len(h.ids) >= h.maxIDs {
		h.dropped++
		return nil
	}
	id := newGitIdentity()
	h.ids[addr] = id
	return id
}

// keep normalizes an address and reports whether the harvest tracks it.
func (h *harvest) keep(name, raw string) (string, bool) {
	addr, ok := normGitAddr(raw)
	if !ok || people.IsBot(name, addr) {
		return "", false
	}
	switch h.classify(addr) {
	case classSeed, classNoreply:
		return addr, true
	case classLead:
		h.leads[names.Registrable(hostOf(addr))] = true
	case classForeign:
		h.foreign[hostOf(addr)] = true
	}
	return "", false
}

// addCommit records one commit identity (author or committer).
func (h *harvest) addCommit(c logCommit, name, raw string, author, belongs bool) {
	addr, ok := h.keep(name, raw)
	if !ok {
		return
	}
	id := h.ident(addr)
	if id == nil {
		return
	}
	name = strings.TrimSpace(name)
	id.names[name]++
	id.commits++
	if belongs {
		id.own++
		id.ownNames[name]++
		if author && len(id.authored) <= maxWorkSHAs {
			id.authored = append(id.authored, c.SHA)
		}
	}
	if id.first == "" || c.Date < id.first {
		id.first = c.Date
	}
	if c.Date > id.last {
		id.last = c.Date
	}
}

func (h *harvest) addTrailer(v string) {
	name, raw, ok := parseTrailerIdent(v)
	if !ok {
		return
	}
	addr, ok := h.keep(name, raw)
	if !ok {
		return
	}
	if id := h.ident(addr); id != nil {
		id.trailers[name]++
		id.trailerN++
	}
}

// readLog runs git log over every ref of the mirror. It reads commit objects
// only: no blob is ever needed, and gitx sets GIT_NO_LAZY_FETCH so a
// partial mirror cannot fetch one behind our back.
func (h *harvest) readLog(ctx context.Context, dir string, own ownership) error {
	maxCommits := envInt(maxCommitsVar, 100000)
	lctx, cancel := context.WithTimeout(ctx, gitLogTimeout)
	defer cancel()
	cmd := gitCmd(lctx, dir, "-c", "log.showSignature=false", "log", "--all", "--no-color", "-z",
		"--max-count="+strconv.Itoa(maxCommits+1), "--format="+logFormat)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("git log: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("git log: %w", err)
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64<<10), maxLogRecord)
	sc.Split(splitNUL)
	capped := false
	for sc.Scan() {
		rec := strings.TrimSpace(sc.Text())
		if rec == "" {
			continue
		}
		if h.commits >= maxCommits {
			capped = true
			break
		}
		c, ok := parseLogRecord(rec)
		if !ok {
			h.malformed++
			continue
		}
		h.commits++
		belongs := own.belongs(c.SHA)
		h.addCommit(c, c.AuthorName, c.AuthorEmail, true, belongs)
		if !strings.EqualFold(strings.TrimSpace(c.CommitterEmail), strings.TrimSpace(c.AuthorEmail)) {
			h.addCommit(c, c.CommitterName, c.CommitterEmail, false, belongs)
		}
		for _, t := range c.Trailers {
			h.addTrailer(t)
		}
	}
	scanErr := sc.Err()
	if capped || scanErr != nil {
		cancel() // stop git: the rest is not read
		_, _ = io.Copy(io.Discard, stdout)
	}
	werr := cmd.Wait()
	switch {
	case errors.Is(scanErr, bufio.ErrTooLong):
		h.gaps = append(h.gaps, fmt.Sprintf("git log: a commit record over %d MB stopped the read after %d commits", maxLogRecord>>20, h.commits))
	case scanErr != nil:
		return fmt.Errorf("git log: %w", scanErr)
	case capped:
		h.gaps = append(h.gaps, fmt.Sprintf("identities read from the newest %d commits only (%s)", maxCommits, maxCommitsVar))
	case lctx.Err() != nil && ctx.Err() == nil:
		h.gaps = append(h.gaps, fmt.Sprintf("git log timed out after %s: identities read from %d commits only", gitLogTimeout, h.commits))
	case werr != nil:
		return fmt.Errorf("git log: %v: %s", werr, clipText(strings.TrimSpace(stderr.String()), 300))
	}
	if h.malformed > 0 {
		h.gaps = append(h.gaps, fmt.Sprintf("%d commit records not readable (separator bytes in a name)", h.malformed))
	}
	if h.dropped > 0 {
		h.gaps = append(h.gaps, fmt.Sprintf("%d identities over the cap of %d not tracked (%s)", h.dropped, h.maxIDs, maxIdentitiesVar))
	}
	return ctx.Err()
}

// splitNUL is a bufio.SplitFunc for NUL-terminated records.
func splitNUL(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, 0); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// peopleKinds are the manifest kinds that name people.
var peopleKinds = map[string]bool{
	manifest.KindPackageJSON: true, manifest.KindPyproject: true, manifest.KindSetupPy: true, manifest.KindSetupCfg: true,
	manifest.KindCodeowners: true, manifest.KindPeople: true, manifest.KindMailmap: true,
}

// treeFile is one blob of the HEAD tree.
type treeFile struct {
	oid     string
	size    int64
	path    string
	missing bool // ls-tree could not size it: the blob is not local
}

// readManifests reads the people manifests of HEAD (bottomup B.2, REVIEW
// C12) through manifest.Parse. Blobs come from git cat-file only, never a
// checkout, and a missing blob is skipped rather than fetched.
func (h *harvest) readManifests(ctx context.Context, dir string) error {
	files, more, err := headManifests(ctx, dir, envInt(maxManifestsVar, 200))
	if err != nil {
		return err
	}
	if more {
		h.gaps = append(h.gaps, fmt.Sprintf("more than %d manifests at HEAD: the rest not read (%s)", len(files), maxManifestsVar))
	}
	over, missing := 0, 0
	var read []treeFile
	for _, f := range files {
		if f.missing {
			missing++
			continue
		}
		if f.size > manifest.MaxBytes {
			over++
			continue
		}
		read = append(read, f)
	}
	blobs, err := catBlobs(ctx, dir, read)
	if err != nil {
		return err
	}
	for _, f := range read {
		data, ok := blobs[f.oid]
		if !ok {
			missing++
			continue
		}
		r := manifest.Parse(f.path, data)
		for _, g := range r.Gaps {
			h.gaps = append(h.gaps, f.path+": "+g)
		}
		h.addManifest(f.path, r)
	}
	if over > 0 {
		h.gaps = append(h.gaps, fmt.Sprintf("%d manifests over %d KB not read", over, manifest.MaxBytes>>10))
	}
	if missing > 0 {
		h.gaps = append(h.gaps, fmt.Sprintf("%d manifests not read: blob missing from the mirror", missing))
	}
	return nil
}

func (h *harvest) addManifest(path string, r manifest.Result) {
	for _, p := range r.People {
		if p.Login != "" {
			if p.Field == "codeowners" {
				h.logins = append(h.logins, p.Login)
			}
			continue
		}
		addr, ok := h.keep(p.Name, p.Addr)
		if !ok {
			continue
		}
		id := h.ident(addr)
		if id == nil {
			continue
		}
		if len(id.manifests) < maxManifestPaths && !containsStr(id.manifests, path) {
			id.manifests = append(id.manifests, path)
		}
		if p.Name != "" {
			id.manNames[p.Name]++
		}
		if p.Alias != "" && !containsStr(id.mailmap, p.Alias) {
			id.mailmap = append(id.mailmap, p.Alias)
		}
	}
}

func containsStr(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// headManifests lists the people manifests of the HEAD tree, at most max. A
// repository with no HEAD (empty) has none.
func headManifests(ctx context.Context, dir string, max int) ([]treeFile, bool, error) {
	lctx, cancel := context.WithTimeout(ctx, gitLogTimeout)
	defer cancel()
	if gitCmd(lctx, dir, "rev-parse", "--verify", "--quiet", "HEAD^{tree}").Run() != nil {
		return nil, false, nil
	}
	cmd := gitCmd(lctx, dir, "ls-tree", "-r", "-z", "-l", "--full-tree", "HEAD")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, false, fmt.Errorf("git ls-tree: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, false, fmt.Errorf("git ls-tree: %w", err)
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	sc.Split(splitNUL)
	var out []treeFile
	more := false
	for sc.Scan() {
		f, ok := parseTreeLine(sc.Text())
		if !ok || !manifest.IsManifest(f.path) || !peopleKinds[manifest.Kind(f.path)] {
			continue
		}
		if len(out) >= max {
			more = true
			break
		}
		out = append(out, f)
	}
	if more || sc.Err() != nil {
		cancel()
		_, _ = io.Copy(io.Discard, stdout)
	}
	werr := cmd.Wait()
	if err := sc.Err(); err != nil {
		return nil, false, fmt.Errorf("git ls-tree: %w", err)
	}
	if werr != nil && !more {
		return nil, false, fmt.Errorf("git ls-tree: %v: %s", werr, clipText(strings.TrimSpace(stderr.String()), 300))
	}
	return out, more, nil
}

// parseTreeLine parses "<mode> blob <oid> <size>\t<path>" from ls-tree -l.
// git prints a word instead of the size ("BAD", or "-") when the blob is not
// in the object store, which a partial mirror without lazy fetch gives: the
// entry is kept with missing set, so the caller reports it.
func parseTreeLine(l string) (treeFile, bool) {
	meta, path, ok := strings.Cut(l, "\t")
	f := strings.Fields(meta)
	if !ok || len(f) != 4 || f[1] != "blob" || !reCommitID.MatchString(f[2]) || path == "" {
		return treeFile{}, false
	}
	if strings.Trim(f[3], "0123456789-") != "" || f[3] == "-" {
		return treeFile{oid: f[2], path: path, missing: true}, true
	}
	n, err := strconv.ParseInt(f[3], 10, 64)
	if err != nil || n < 0 {
		return treeFile{}, false
	}
	return treeFile{oid: f[2], size: n, path: path}, true
}

// catBlobs reads blobs through one git cat-file --batch. A blob the mirror
// does not hold is reported as missing and left out.
func catBlobs(ctx context.Context, dir string, files []treeFile) (map[string][]byte, error) {
	out := map[string][]byte{}
	if len(files) == 0 {
		return out, nil
	}
	var in strings.Builder
	for _, f := range files {
		in.WriteString(f.oid + "\n")
	}
	lctx, cancel := context.WithTimeout(ctx, gitLogTimeout)
	defer cancel()
	cmd := gitCmd(lctx, dir, "cat-file", "--batch")
	cmd.Stdin = strings.NewReader(in.String())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("git cat-file: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("git cat-file: %w", err)
	}
	r := bufio.NewReader(stdout)
	rerr := readBatch(r, len(files), out)
	if rerr != nil {
		cancel()
		_, _ = io.Copy(io.Discard, stdout)
	}
	werr := cmd.Wait()
	if rerr != nil {
		return nil, fmt.Errorf("git cat-file: %w", rerr)
	}
	if werr != nil {
		return nil, fmt.Errorf("git cat-file: %v: %s", werr, clipText(strings.TrimSpace(stderr.String()), 300))
	}
	return out, nil
}

// readBatch reads n cat-file --batch answers into out.
func readBatch(r *bufio.Reader, n int, out map[string][]byte) error {
	for i := 0; i < n; i++ {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		f := strings.Fields(hdr)
		if len(f) == 2 && f[1] == "missing" {
			continue
		}
		if len(f) != 3 {
			return fmt.Errorf("unexpected batch header %q", clipText(hdr, 80))
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || size < 0 || size > manifest.MaxBytes {
			return fmt.Errorf("unexpected batch size %q", clipText(f[2], 20))
		}
		buf := make([]byte, size+1) // the content and its newline
		if _, err := io.ReadFull(r, buf); err != nil {
			return err
		}
		if f[1] == "blob" {
			out[f[0]] = buf[:size]
		}
	}
	return nil
}

// machineLocals are local parts of machine and service accounts. On a seed
// subdomain (root@build01.acme.com) they name a host, not a person.
var machineLocals = map[string]bool{}

func init() {
	for _, l := range strings.Fields(`root ubuntu ec2-user centos debian fedora pi vagrant jenkins git gitlab-runner
		runner build builder deploy deployer ci cd docker user dev developer administrator localadmin kali www-data
		nobody test tester ansible puppet chef automation svc bot daemon`) {
		machineLocals[l] = true
	}
}

// seedKind sorts a seed-domain address: a role mailbox, a machine identity,
// or a real one.
func seedKind(addr string) (role, machine bool) {
	if people.IsRoleAddress(addr) {
		return true, false
	}
	local, _, _ := strings.Cut(addr, "@")
	local, _, _ = strings.Cut(local, "+")
	return false, machineLocals[local]
}

// repoRef names a repo in evidence values and email commit counts: the key
// for GitHub (as git_authors writes it), platform:key elsewhere.
func repoRef(e store.Entity) string {
	if e.Platform == "github" {
		return e.Key
	}
	return e.Platform + ":" + e.Key
}

// repoWebURL is the evidence URL of a repo, "" where none is known.
func repoWebURL(e store.Entity) string {
	u, _ := weblink.Repo(e)
	return u
}

// errPeopleBudget stops the emitter when MUNCHER_BOTTOMUP_MAX_PEOPLE is reached.
var errPeopleBudget = errors.New("bottom-up people budget reached")

// identityEmitter writes one repo's harvest to the graph.
type identityEmitter struct {
	env      *engine.Env
	out      *engine.Out
	repo     store.Entity
	own      ownership
	ref      string
	src      string
	subject  string
	company  bool
	maxNew   int
	maxPpl   int64
	prevNew  int // new addresses earlier runs on this repo created (data.bottomup_new)
	newCount int
	seeds    int
	// real seed addresses emitted, and the parsed name keys each used
	real map[string][]string
}

func newIdentityEmitter(env *engine.Env, out *engine.Out, e store.Entity, own ownership) *identityEmitter {
	prev, _ := e.Data[bottomupNewKey].(float64)
	return &identityEmitter{env: env, out: out, repo: e, own: own, ref: repoRef(e), src: repoWebURL(e),
		subject: "repo:" + e.Platform + ":" + e.Key, company: RepoScope(e) == ScopeCompany,
		maxNew: envInt(maxNewPerRepoVar, 25), maxPpl: int64(envInt(maxPeopleVar, 300)), prevNew: int(prev), real: map[string][]string{}}
}

func (em *identityEmitter) emit(h *harvest) error {
	var seeds, noreply []string
	for a := range h.ids {
		if h.classify(a) == classNoreply {
			noreply = append(noreply, a)
		} else {
			seeds = append(seeds, a)
		}
	}
	// The addresses with the most commits first, so the per-repo cap keeps
	// the real working identities.
	weight := func(a string) int { id := h.ids[a]; return id.commits + id.trailerN + len(id.manifests) }
	sort.Slice(seeds, func(i, j int) bool {
		wi, wj := weight(seeds[i]), weight(seeds[j])
		return wi > wj || (wi == wj && seeds[i] < seeds[j])
	})
	sort.Strings(noreply)
	em.seeds = len(seeds)
	skipped := 0
	for i, a := range seeds {
		done, err := em.seed(a, h.ids[a])
		if errors.Is(err, errPeopleBudget) {
			return fmt.Errorf("%w: %s=%d reached, %d company addresses of this repo not processed (raise it to continue)",
				engine.ErrOverBudget, maxPeopleVar, em.maxPpl, len(seeds)-i)
		}
		if err != nil {
			return err
		}
		if !done {
			skipped++
		}
	}
	if skipped > 0 {
		em.out.Gap(em.subject, fmt.Sprintf("%d more company addresses not harvested (%s=%d new addresses per third-party repo)", skipped, maxNewPerRepoVar, em.maxNew))
	}
	if err := em.noreply(h, noreply); err != nil {
		return err
	}
	if err := em.mailmap(h, seeds); err != nil {
		return err
	}
	if err := em.codeowners(h.logins); err != nil {
		return err
	}
	if err := em.leads(h.leads); err != nil {
		return err
	}
	if n := len(h.foreign); n > 0 {
		// Hosts of the company's clients (engagement or implant hosts):
		// only how many, never which (bottomup B.0.7).
		if _, err := em.out.Entity(KRepo, em.repo.Platform, em.repo.Key, "", map[string]any{"foreign_company_hosts": n}); err != nil {
			return err
		}
	}
	return nil
}

// seed emits one seed-domain address. done is false when the per-repo cap
// on new addresses left it out.
func (em *identityEmitter) seed(addr string, id *gitIdentity) (bool, error) {
	role, machine := seedKind(addr)
	switch {
	case role:
		return true, em.zeroPoint(addr, id, map[string]any{"role_address": true}, featRoleInGit, "")
	case machine:
		host := hostOf(addr)
		if host == names.Registrable(host) {
			host = ""
		}
		return true, em.zeroPoint(addr, id, map[string]any{"internal_domain": true}, featInternalInGit, host)
	}
	eid, err := em.env.Store.Lookup(KEmail, "", addr)
	if err != nil {
		return false, fmt.Errorf("lookup %s: %w", clipKey(addr), err)
	}
	// Company repos have no cap, as in git_authors. More new addresses than
	// the cap in one third-party repo means a dump or a mirror of a company
	// monorepo.
	if eid == 0 && !em.company && em.prevNew+em.newCount >= em.maxNew {
		return false, nil
	}
	if err := em.realAddress(addr, id, eid == 0); err != nil {
		return true, err
	}
	if eid == 0 && !em.company {
		em.newCount++
		// The count is kept on the repo: a rerun (an authors mirror re-queues
		// its own job for every new author) must not harvest another batch.
		if _, err := em.out.Entity(KRepo, em.repo.Platform, em.repo.Key, "", map[string]any{bottomupNewKey: em.prevNew + em.newCount}); err != nil {
			return true, err
		}
	}
	return true, nil
}

// zeroPoint records a role or machine address: an email worth nothing, and
// for a machine on a seed subdomain the host as a lead.
func (em *identityEmitter) zeroPoint(addr string, id *gitIdentity, data map[string]any, feature, host string) error {
	em.commitData(addr, id, data)
	eid, err := linkEmailAt(em.out, 0, addr, data, 0)
	if err != nil {
		return err
	}
	if err := em.out.Evidence(eid, feature, em.ref, 0, em.src); err != nil {
		return err
	}
	if host == "" {
		return nil
	}
	// "internal" puts it in the report's internal hostnames section, as
	// git_authors does for machine-local company hosts.
	hid, err := em.out.Entity(KHost, "", host, host, map[string]any{"internal": true, "lead": true})
	if err != nil {
		return err
	}
	return em.out.Evidence(hid, featInternalInGit, addr, 0, em.src)
}

// commitData adds the commit statistics of addr in this repo to data, merged
// with what other repos recorded.
func (em *identityEmitter) commitData(addr string, id *gitIdentity, data map[string]any) {
	var cur store.Entity
	if eid, err := em.env.Store.Lookup(KEmail, "", addr); err == nil && eid != 0 {
		cur, _ = em.env.Store.Entity(eid)
	}
	all := map[string]int{}
	for k, v := range id.names {
		all[k] += v
	}
	for k, v := range id.trailers {
		all[k] += v
	}
	for k, v := range id.manNames {
		all[k] += v
	}
	gn := map[string]bool{}
	if l, ok := cur.Data["git_names"].([]any); ok {
		for _, v := range l {
			if s, _ := v.(string); s != "" {
				gn[s] = true
			}
		}
	}
	for k := range all {
		if k != "" && len(gn) < maxGitNames {
			gn[k] = true
		}
	}
	if len(gn) > 0 {
		data["git_names"] = sortedSet(gn)
	}
	if id.commits == 0 {
		return
	}
	data["commits"] = map[string]any{em.ref: id.commits}
	first, last := id.first, id.last
	if f := str(cur.Data, "first_commit"); f != "" && f < first {
		first = f
	}
	if l := str(cur.Data, "last_commit"); l > last {
		last = l
	}
	data["first_commit"], data["last_commit"] = first, last
}

// realAddress emits a real seed-domain address and its person, anchored at
// engine.AnchorDepth, with the evidence of how it was seen here.
func (em *identityEmitter) realAddress(addr string, id *gitIdentity, isNew bool) error {
	var nameSrc map[string]int
	switch {
	case id.commits > 0:
		nameSrc = id.names
	case id.trailerN > 0:
		nameSrc = id.trailers
	default:
		nameSrc = id.manNames
	}
	nm := bestName(nameSrc)
	n, ok := people.ParseName(nm)
	pid, err := em.owner(addr, n, ok && !people.IsPlaceholderName(nm))
	if err != nil {
		return err
	}
	data := map[string]any{}
	if isNew {
		data["found_by"] = "mirror"
	}
	em.commitData(addr, id, data)
	eid, err := linkEmailAt(em.out, pid, addr, data, engine.AnchorDepth)
	if err != nil {
		return err
	}
	var keys []string
	for k := range nameSrc {
		if p, ok := people.ParseName(k); ok && !people.IsPlaceholderName(k) {
			keys = append(keys, p.Key())
		}
	}
	em.real[addr] = keys
	switch {
	case id.commits > 0:
		if err := em.both(pid, eid, featCommitAddress, addr, PtsCommitCompanyEmail, em.src); err != nil {
			return err
		}
	case id.trailerN > 0:
		// Co-authored-by and Signed-off-by are typed by the committer, not
		// the address owner: a claim, and never a scan-scope author.
		if err := em.both(pid, eid, featTrailerAddress, addr, PtsTrailerAddress, em.src); err != nil {
			return err
		}
	}
	for _, p := range id.manifests {
		if err := em.both(pid, eid, featManifestAddress, addr, PtsManifestAddress, em.src, em.ref+":"+p); err != nil {
			return err
		}
	}
	if RepoScope(em.repo) == ScopeWorkEmail && len(id.authored) > 0 {
		// The address authored this third-party repo's own commits: they
		// are in scan scope (and a scan that ran without them is re-queued).
		if err := allowAuthor(em.env, em.out, em.repo.ID, addr, id.authored, "employee_commit_with_company_email", em.src); err != nil {
			return err
		}
	}
	return nil
}

// both records a feature on the person (value: the address) and on the email
// (value: where it was seen, the repo by default).
func (em *identityEmitter) both(pid, eid int64, feature, addr string, pts float64, src string, emailValue ...string) error {
	if pid != 0 {
		if err := em.out.Evidence(pid, feature, addr, pts, src); err != nil {
			return err
		}
	}
	v := em.ref
	if len(emailValue) > 0 {
		v = emailValue[0]
	}
	return em.out.Evidence(eid, feature, v, pts, src)
}

// owner returns the person behind addr, creating one from n when create is
// set and nobody owns it. A creation counts against MUNCHER_BOTTOMUP_MAX_PEOPLE.
func (em *identityEmitter) owner(addr string, n people.Name, create bool) (int64, error) {
	st := em.env.Store
	reserved := false
	if create {
		pid, err := personForEmail(em.env, addr)
		if err != nil {
			return 0, err
		}
		existing := int64(0)
		if pid == 0 {
			if existing, err = st.Lookup(KPerson, "", n.Key()); err != nil {
				return 0, err
			}
		}
		if pid == 0 && existing == 0 {
			total, err := st.AddMetaInt(bottomupPeopleKey, 1)
			if err != nil {
				return 0, err
			}
			if total > em.maxPpl {
				if _, err := st.AddMetaInt(bottomupPeopleKey, -1); err != nil {
					return 0, err
				}
				return 0, errPeopleBudget
			}
			reserved = true
		}
	}
	pid, created, err := ownerOrCreateAt(em.env, em.out, addr, n, create, "", engine.AnchorDepth)
	if reserved && (err != nil || !created) {
		// Another job created that person meanwhile, or nothing was made.
		if _, rerr := st.AddMetaInt(bottomupPeopleKey, -1); rerr != nil {
			return 0, errors.Join(err, rerr)
		}
	}
	return pid, err
}

// account creates the account behind a noreply address.
func (em *identityEmitter) account(addr string) (int64, string, error) {
	platform, login, ok := noreplyLogin(addr)
	if !ok {
		return 0, "", nil
	}
	data := map[string]any{}
	if platform == "github" {
		// <id>+<login>@users.noreply.github.com carries the account's
		// numeric id, which survives renames.
		if idStr, _, ok := strings.Cut(addr, "+"); ok {
			if n, err := strconv.ParseInt(idStr, 10, 64); err == nil {
				data["gh_id"] = n
			}
		}
	}
	aid, err := em.out.Entity(KAccount, platform, login, login, data)
	return aid, login, err
}

// noreply handles private commit addresses. In a company repo the commits
// that belong to it make the account a contributor (as git_authors does for
// non-forks, here also for a fork's own commits and PR heads). Anywhere, the
// narrow alias rule (bottomup B.3) ties it to a person: on commits that
// belong to the repo it used a git name that parses, the same name is used
// here with a real seed address, that address's person carries that name,
// and no other noreply login in the repo uses the name.
func (em *identityEmitter) noreply(h *harvest, addrs []string) error {
	seedsByName := map[string][]string{}
	for a, keys := range em.real {
		for _, k := range keys {
			seedsByName[k] = append(seedsByName[k], a)
		}
	}
	loginsByName := map[string]map[string]bool{}
	for _, a := range addrs {
		for nm := range h.ids[a].ownNames {
			if n, ok := people.ParseName(nm); ok && !people.IsPlaceholderName(nm) {
				if loginsByName[n.Key()] == nil {
					loginsByName[n.Key()] = map[string]bool{}
				}
				loginsByName[n.Key()][a] = true
			}
		}
	}
	ambiguous := 0
	for _, a := range addrs {
		id := h.ids[a]
		if id.own == 0 {
			continue // inherited or copied history ties nothing
		}
		var aid int64
		if em.company {
			var err error
			if aid, _, err = em.account(a); err != nil {
				return err
			}
			if err := em.contributor(aid, id); err != nil {
				return err
			}
		}
		for _, nm := range keysOf(id.ownNames) {
			n, ok := people.ParseName(nm)
			if !ok || people.IsPlaceholderName(nm) || len(seedsByName[n.Key()]) == 0 {
				continue
			}
			if len(loginsByName[n.Key()]) > 1 {
				ambiguous++
				continue
			}
			pid, err := em.namedOwner(seedsByName[n.Key()], n.Key())
			if err != nil || pid == 0 {
				if err != nil {
					return err
				}
				continue
			}
			if aid == 0 {
				if aid, _, err = em.account(a); err != nil {
					return err
				}
			}
			pts, namePts := float64(MNoreplyAlias), float64(MNameRare)
			if commonName(em.env, pid) {
				pts, namePts = MNoreplyAlias-1, MNameCommon
			}
			if err := em.out.Match(pid, aid, featNoreplyAlias, a, pts, em.src); err != nil {
				return err
			}
			if err := em.out.Match(pid, aid, "name_exact", n.Full, namePts, em.src); err != nil {
				return err
			}
		}
	}
	if ambiguous > 0 {
		em.out.Gap(em.subject, fmt.Sprintf("%d git names used by more than one noreply login: not tied to anyone", ambiguous))
	}
	return nil
}

// contributor records a company repo contributor found by a noreply address,
// with the weak name match git_authors also makes.
func (em *identityEmitter) contributor(aid int64, id *gitIdentity) error {
	if aid == 0 {
		return nil
	}
	if err := em.out.Evidence(aid, "contributor_to_company_repo", em.repo.Key, PtsContributor, em.src); err != nil {
		return err
	}
	if n, ok := people.ParseName(bestName(id.ownNames)); ok {
		pid, err := em.env.Store.Lookup(KPerson, "", n.Key())
		if err != nil {
			return err
		}
		if err := em.out.Match(pid, aid, "name_exact", n.Full, MNameRare, em.src); err != nil {
			return err
		}
	}
	return em.out.Edge(aid, em.repo.ID, "contributed")
}

// namedOwner returns the one person owning one of addrs whose key is key.
func (em *identityEmitter) namedOwner(addrs []string, key string) (int64, error) {
	found := int64(0)
	for _, a := range addrs {
		pid, err := personForEmail(em.env, a)
		if err != nil {
			return 0, err
		}
		if pid == 0 {
			continue
		}
		p, err := em.env.Store.Entity(pid)
		if err != nil {
			return 0, err
		}
		if p.Key != key {
			continue
		}
		if found != 0 && found != pid {
			return 0, nil // two people share the name: not tied
		}
		found = pid
	}
	return found, nil
}

// commonName reports a person whose name GitHub name search found too often
// to be distinctive.
func commonName(env *engine.Env, pid int64) bool {
	ms, err := env.Store.Matches(pid, 0)
	if err != nil {
		return false
	}
	for _, m := range ms {
		if m.Feature == "name_exact" && m.Collector == "gh_name_search" && m.Points == MNameCommon {
			return true
		}
	}
	return false
}

// mailmap ties a noreply address that .mailmap states is the same person as
// a real seed address (bottomup B.3). The file says so explicitly, so no name
// condition applies, but it must be the repo's own: a fork or a copy carries
// its parent's .mailmap.
func (em *identityEmitter) mailmap(h *harvest, seeds []string) error {
	if !em.own.all {
		return nil
	}
	for _, a := range seeds {
		id := h.ids[a]
		if len(id.mailmap) == 0 {
			continue
		}
		if _, ok := em.real[a]; !ok {
			continue // a role or machine address, or left out by the cap
		}
		pid, err := personForEmail(em.env, a)
		if err != nil {
			return err
		}
		if pid == 0 {
			continue
		}
		for _, alias := range id.mailmap {
			aid, _, err := em.account(alias)
			if err != nil {
				return err
			}
			if err := em.out.Match(pid, aid, featMailmapAlias, a, MMailmapAlias, em.src); err != nil {
				return err
			}
		}
	}
	return nil
}

// reForgeLogin is a GitHub or GitLab user login as CODEOWNERS writes it.
var reForgeLogin = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)

// codeowners makes the @logins of a company repo's own CODEOWNERS company
// contributors (the same fact class as contributing to it). Team owners
// (org/team) name no one.
func (em *identityEmitter) codeowners(logins []string) error {
	if !em.company || !em.own.all || len(logins) == 0 {
		return nil
	}
	platform := em.repo.Platform
	if platform != "github" && platform != "gitlab" {
		return nil
	}
	seen := map[string]bool{}
	for _, l := range logins {
		l = orgKey(l)
		if seen[l] || strings.Contains(l, "/") || !reForgeLogin.MatchString(l) || (platform == "github" && !reGitHubLogin.MatchString(l)) {
			continue
		}
		seen[l] = true
		aid, err := em.out.Entity(KAccount, platform, l, l, nil)
		if err != nil {
			return err
		}
		if err := em.out.Evidence(aid, "contributor_to_company_repo", em.repo.Key, PtsContributor, em.src); err != nil {
			return err
		}
		if err := em.out.Edge(aid, em.repo.ID, "contributed"); err != nil {
			return err
		}
	}
	return nil
}

// leads records company-like registrable domains seen in commit addresses
// (a short alternate domain, say). They are analyst leads with 0 points and
// never seeds: no collector expands a domain that is not a seed.
func (em *identityEmitter) leads(set map[string]bool) error {
	ds := sortedSet(set)
	if len(ds) > maxLeadDomains {
		em.out.Gap(em.subject, fmt.Sprintf("%d company-like domains in commit addresses: kept the first %d as leads", len(ds), maxLeadDomains))
		ds = ds[:maxLeadDomains]
	}
	for _, d := range ds {
		id, err := em.out.Entity(KDomain, "", d, d, map[string]any{"lead": true})
		if err != nil {
			return err
		}
		if err := em.out.Evidence(id, featLeadDomain, em.ref, 0, em.src); err != nil {
			return err
		}
	}
	return nil
}
