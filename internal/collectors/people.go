package collectors

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/gitx"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// More entity kinds.
const (
	KPerson = "person"
)

// Points for the people stage. A person's score is how sure we are that they
// work (or worked) at the company.
const (
	PtsCommitCompanyEmail = 8 // committed with an @company address
	PtsRecordCompanyEmail = 5 // breach/enrichment record lists an @company address
	PtsRecordCompanyName  = 3 // record's employer field names the company
	PtsRecordOtherCompany = -2
	PtsSERPCompany        = 4 // LinkedIn search result title/snippet names the company
	PtsContributor        = 3 // contributed to a company repo
	PtsLinkedAccount      = 5 // a company-affiliated person's record names this account
)

// personData builds the data map for a person.
func personData(n people.Name, title, location string) map[string]any {
	d := map[string]any{"first": n.First, "last": n.Last}
	if title = strings.TrimSpace(title); title != "" {
		d["title"] = title
		d["role_class"] = people.RoleClass(title)
	}
	if location = strings.TrimSpace(location); location != "" {
		d["location"] = location
	}
	return d
}

func upsertPerson(out *engine.Out, n people.Name, title, location string) (int64, error) {
	return upsertPersonAt(out, n, title, location, 0)
}

// upsertPersonAt is upsertPerson at an anchor depth (see entityAt).
func upsertPersonAt(out *engine.Out, n people.Name, title, location string, depth int) (int64, error) {
	return entityAt(out, KPerson, "", n.Key(), n.Full, personData(n, title, location), depth)
}

// entityAt upserts at an anchor depth (engine.AnchorDepth for seed-domain
// addresses and their people), or one level below the parent when depth is 0.
// An entity that already exists only ever moves up.
func entityAt(out *engine.Out, kind, platform, key, label string, data map[string]any, depth int) (int64, error) {
	if depth <= 0 {
		return out.Entity(kind, platform, key, label, data)
	}
	return out.EntityAt(kind, platform, key, label, data, depth)
}

// personForEmail returns the person already linked to an address, or 0.
func personForEmail(env *engine.Env, addr string) (int64, error) {
	eid, err := env.Store.Lookup(KEmail, "", strings.ToLower(addr))
	if err != nil || eid == 0 {
		return 0, err
	}
	ps, err := env.Store.Sources(eid, "has_email")
	if err != nil || len(ps) == 0 {
		return 0, err
	}
	return ps[0], nil
}

// emailOwnerMu makes "find the owner of this address, else create a person and
// link it" atomic across concurrent jobs, so one address never gets two people.
var emailOwnerMu sync.Mutex

// ownerOrCreate returns the person who owns addr. If nobody does and create is
// set, it creates a person from n and links the address. created reports whether
// the person record was made here.
func ownerOrCreate(env *engine.Env, out *engine.Out, addr string, n people.Name, create bool, location string) (pid int64, created bool, err error) {
	return ownerOrCreateAt(env, out, addr, n, create, location, 0)
}

// ownerOrCreateAt is ownerOrCreate with the person and the address anchored at
// depth (0 means one level below the parent). An owner that already exists is
// moved up to that depth too, so a seed address found deep in the graph still
// lands its person at engine.AnchorDepth.
func ownerOrCreateAt(env *engine.Env, out *engine.Out, addr string, n people.Name, create bool, location string, depth int) (pid int64, created bool, err error) {
	emailOwnerMu.Lock()
	defer emailOwnerMu.Unlock()
	if pid, err = personForEmail(env, addr); err != nil || pid != 0 || !create {
		if err == nil && pid != 0 && depth > 0 {
			_, err = env.Store.LowerDepth(pid, min(depth, out.Parent().Depth+1))
		}
		return pid, false, err
	}
	if people.IsRoleAddress(addr) {
		return 0, false, nil // a shared mailbox never becomes a person
	}
	existed, err := env.Store.Lookup(KPerson, "", n.Key())
	if err != nil {
		return 0, false, err
	}
	if pid, err = upsertPersonAt(out, n, "", location, depth); err != nil {
		return 0, false, err
	}
	_, err = linkEmailAt(out, pid, addr, nil, depth)
	return pid, existed == 0, err
}

// linkEmail creates an email entity and links it to a person (personID may be
// 0). Role addresses (info@, consulting@, ...) are flagged and never linked.
func linkEmail(out *engine.Out, personID int64, addr string, data map[string]any) (int64, error) {
	return linkEmailAt(out, personID, addr, data, 0)
}

// linkEmailAt is linkEmail with the address anchored at depth (see entityAt).
func linkEmailAt(out *engine.Out, personID int64, addr string, data map[string]any, depth int) (int64, error) {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if people.IsRoleAddress(addr) {
		if data == nil {
			data = map[string]any{}
		}
		data["role_address"], personID = true, 0
	}
	id, err := entityAt(out, KEmail, "", addr, addr, data, depth)
	if err != nil || personID == 0 {
		return id, err
	}
	return id, out.Edge(personID, id, "has_email")
}

// reGitLabNoreply is GitLab's private commit address, <id>-<login>@users.noreply.gitlab.com.
var reGitLabNoreply = regexp.MustCompile(`(?i)^[0-9]+-([a-z0-9][a-z0-9_.-]*)@users\.noreply\.gitlab\.com$`)

// noreplyLogin extracts the account behind a forge's private commit address:
// platform "github" (people.NoreplyLogin) or "gitlab". The login is lower case.
func noreplyLogin(email string) (platform, login string, ok bool) {
	if l, ok := people.NoreplyLogin(email); ok {
		return "github", l, true
	}
	if m := reGitLabNoreply.FindStringSubmatch(strings.TrimSpace(email)); m != nil {
		return "gitlab", strings.ToLower(m[1]), true
	}
	return "", "", false
}

// linkAccount creates an account entity (linkedin, x, github...) and links it to a person.
func linkAccount(out *engine.Out, personID int64, platform, handle, rel string) (int64, error) {
	handle = strings.ToLower(strings.Trim(strings.TrimSpace(handle), "/@"))
	if handle == "" {
		return 0, nil
	}
	id, err := out.Entity(KAccount, platform, handle, handle, nil)
	if err != nil || personID == 0 {
		return id, err
	}
	return id, out.Edge(personID, id, rel)
}

func companyRepo(e store.Entity) bool {
	return e.Kind == KRepo && e.Platform == "github" && e.Points >= engine.Probable && !boolean(e.Data, "fork")
}

// GHContributors lists contributors of company repos.
type GHContributors struct{}

func (GHContributors) Name() string { return "gh_contributors" }

func (GHContributors) Accepts(_ *engine.Env, e store.Entity) bool { return companyRepo(e) }

func (GHContributors) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	path := "/repos/" + e.Key + "/contributors?per_page=100"
	truncated, err := env.GitHub.Paginate(ctx, path, 5, func(p github.Page) error {
		for _, raw := range p.Items {
			var c struct {
				Login         string `json:"login"`
				Type          string `json:"type"`
				Contributions int    `json:"contributions"`
			}
			if err := json.Unmarshal(raw, &c); err != nil {
				return err
			}
			if c.Type == "Bot" || people.IsBot(c.Login, "") {
				continue
			}
			id, err := out.Entity(KAccount, "github", orgKey(c.Login), c.Login, map[string]any{"contributions": map[string]any{e.Key: c.Contributions}})
			if err != nil {
				return err
			}
			if err := out.Evidence(id, "contributor_to_company_repo", e.Key, PtsContributor, p.URL); err != nil {
				return err
			}
			if err := out.Edge(id, e.ID, "contributed"); err != nil {
				return err
			}
		}
		return nil
	})
	if truncated {
		out.Gap("repo:"+e.Key, "contributor list capped at 500")
	}
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "too large") {
		out.Gap("repo:"+e.Key, "GitHub will not list contributors for a repo this large; commit authors come from git_authors")
		return nil
	}
	return err
}

// GitAuthors makes a blobless bare clone of each company repo (commits and trees
// only, cheap) and harvests every author and committer identity from all refs.
// Company-domain addresses become people; noreply addresses become GitHub accounts.
// The mirror is reused by the scanning stage later.
type GitAuthors struct{}

func (GitAuthors) Name() string { return "git_authors" }

func (GitAuthors) Accepts(_ *engine.Env, e store.Entity) bool { return companyRepo(e) }

// maxBloblessKB skips gigantic repos (size_kb is GitHub's whole-repo size).
const maxBloblessKB = 4 << 20

type identity struct {
	names   map[string]int
	commits int
	first   string
	last    string
}

// allowFileProtocol is only flipped by tests that clone local fixture repos.
var allowFileProtocol = false

// CloneBase is the URL prefix for GitHub clones (tests point it at local repos).
var CloneBase = "https://github.com/"

// gitCmd runs git with the hardened options of internal/gitx.
func gitCmd(ctx context.Context, dir string, args ...string) *exec.Cmd {
	return gitCmdOpts(ctx, dir, gitx.Opts{}, args...)
}

// gitCmdOpts is gitCmd with transport options (self-hosted remotes).
func gitCmdOpts(ctx context.Context, dir string, o gitx.Opts, args ...string) *exec.Cmd {
	o.AllowFile = o.AllowFile || allowFileProtocol
	return gitx.Command(ctx, dir, o, args...)
}

// mirrorLocks serializes every job that writes or reads one mirror directory
// (git_authors, code_mirror, scanners), which the engine may run concurrently.
var mirrorLocks sync.Map

func lockMirror(dst string) func() {
	m, _ := mirrorLocks.LoadOrStore(dst, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// Mirror creates or refreshes a blobless bare clone.
func Mirror(ctx context.Context, dst, cloneURL string) error {
	// The same URL rules as MirrorFull: anonymous http(s) only.
	if err := checkRemoteURL(cloneURL, gitx.Opts{}); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	var cmd *exec.Cmd
	if _, err := os.Stat(filepath.Join(dst, "HEAD")); err == nil {
		args := []string{"fetch", "--quiet", "--prune", "origin", "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"}
		if isPartial(ctx, dst) {
			args = append(args[:3], append([]string{"--filter=blob:none"}, args[3:]...)...) // a full mirror stays full
		}
		cmd = gitCmd(ctx, dst, args...)
	} else {
		if err := removeMirror(dst); err != nil { // leftovers of an interrupted clone
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		cmd = gitCmd(ctx, filepath.Dir(dst), "clone", "--quiet", "--bare", "--filter=blob:none", cloneURL, dst)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (GitAuthors) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	if kb, _ := e.Data["size_kb"].(float64); kb > maxBloblessKB {
		out.Gap("repo:"+e.Key, fmt.Sprintf("skipped author harvest: repo is %.0f MB", kb/1024))
		return nil
	}
	dst, err := MirrorPath(env, "github", e.Key)
	if err != nil {
		out.Gap("repo:"+e.Key, "skipped author harvest: "+err.Error())
		return nil
	}
	defer lockMirror(dst)()
	if err := Mirror(ctx, dst, CloneBase+e.Key+".git"); err != nil {
		return err
	}
	// The measured size of the blobless clone. MirrorStats counts it only
	// once CodeMirror sets mirror_path, and CodeMirror then replaces it with
	// the full mirror's size.
	if _, err := out.Entity(KRepo, e.Platform, e.Key, "", map[string]any{"disk_kb": dirKB(dst)}); err != nil {
		return err
	}
	cmd := gitCmd(ctx, dst, "log", "--all", "--no-color", "--format=%an%x1f%ae%x1f%cn%x1f%ce%x1f%aI")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	ids := map[string]*identity{}
	add := func(name, email, date string) {
		email, ok := people.NormAddr(email)
		if !ok || people.IsBot(name, email) {
			return
		}
		id := ids[email]
		if id == nil {
			id = &identity{names: map[string]int{}, first: date, last: date}
			ids[email] = id
		}
		id.names[strings.TrimSpace(name)]++
		id.commits++
		if date < id.first {
			id.first = date
		}
		if date > id.last {
			id.last = date
		}
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\x1f")
		if len(f) != 5 {
			continue
		}
		add(f[0], f[1], f[4])
		if f[3] != f[1] {
			add(f[2], f[3], f[4])
		}
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("git log: %w", err)
	}
	src := "https://github.com/" + e.Key
	for email, id := range ids {
		if err := emitIdentity(env, out, e, src, email, id); err != nil {
			return err
		}
	}
	env.Log.Info("git authors", "repo", e.Key, "identities", len(ids))
	return nil
}

// bestName is the most used name, preferring any real name over a
// setup-guide placeholder ("Your Name") however often that was used.
func bestName(m map[string]int) string {
	best, n, bestPh := "", -1, true
	for k, v := range m {
		ph := people.IsPlaceholderName(k)
		if (bestPh && !ph) || (ph == bestPh && (v > n || (v == n && len(k) > len(best)))) {
			best, n, bestPh = k, v, ph
		}
	}
	return best
}

func emitIdentity(env *engine.Env, out *engine.Out, repo store.Entity, src, email string, id *identity) error {
	stats := map[string]any{"commits": map[string]any{repo.Key: id.commits}, "git_names": keysOf(id.names)}
	if login, ok := people.NoreplyLogin(email); ok {
		// <id>+<login>@users.noreply.github.com carries the account's numeric
		// id, which survives renames: it ties a deleted login to its new name.
		if id, _, ok := strings.Cut(strings.ToLower(email), "+"); ok {
			if n, err := strconv.ParseInt(id, 10, 64); err == nil {
				stats["gh_id"] = n
			}
		}
		aid, err := out.Entity(KAccount, "github", login, login, stats)
		if err != nil {
			return err
		}
		// Same fact as the contributors API: share the feature so it is not counted twice.
		if err := out.Evidence(aid, "contributor_to_company_repo", repo.Key, PtsContributor, src); err != nil {
			return err
		}
		// The git author name on noreply commits is a (weak) name match.
		if n, ok := people.ParseName(bestName(id.names)); ok {
			if pid, err := env.Store.Lookup(KPerson, "", n.Key()); err != nil {
				return err
			} else if pid != 0 {
				if err := out.Match(pid, aid, "name_exact", n.Full, MNameRare, src); err != nil {
					return err
				}
			}
		}
		return out.Edge(aid, repo.ID, "contributed")
	}
	stats["first_commit"], stats["last_commit"] = id.first, id.last
	host := names.Host(email)
	onDomain := env.Run.Config.IsSeedDomain(host)
	if !onDomain && (people.IsUnroutableHost(host) || people.IsPlaceholderName(bestName(id.names))) {
		return emitMachineIdentity(env, out, repo, src, email, host, stats)
	}
	role := onDomain && people.IsRoleAddress(email)
	if role {
		stats["role_address"] = true // a shared mailbox, not a person
	}
	var pid int64
	if onDomain && !role {
		// An address already tied to a person keeps that person (git aliases,
		// nicknames); otherwise create one from the most used author name.
		n, ok := people.ParseName(bestName(id.names))
		var err error
		if pid, _, err = ownerOrCreate(env, out, email, n, ok, ""); err != nil {
			return err
		}
	}
	if pid != 0 {
		if err := out.Evidence(pid, "commit_email_on_company_domain", email, PtsCommitCompanyEmail, src); err != nil {
			return err
		}
	}
	eid, err := linkEmail(out, pid, email, stats)
	if err != nil {
		return err
	}
	if onDomain {
		return out.Evidence(eid, "commit_email_on_company_domain", repo.Key, PtsCommitCompanyEmail, src)
	}
	return out.Evidence(eid, "commit_author_on_company_repo", repo.Key, PtsContributor-1, src)
}

// emitMachineIdentity records a commit author whose address is a placeholder
// or machine-local name (you@example.com, dev@laptop.local, root@kali). It is
// worth nothing as an address, except when the host names the company
// (jdoe@corp.acme.local): that discloses the internal domain, a recon lead.
func emitMachineIdentity(env *engine.Env, out *engine.Out, repo store.Entity, src, email, host string, stats map[string]any) error {
	if internalCompanyHost(env, host) {
		stats["internal_domain"] = true
		eid, err := linkEmail(out, 0, email, stats)
		if err != nil {
			return err
		}
		hid, err := out.Entity(KHost, "", strings.ToLower(host), host, map[string]any{"internal": true})
		if err != nil {
			return err
		}
		if err := out.Evidence(hid, "internal_domain_in_git_identity", email, 0, src); err != nil {
			return err
		}
		return out.Evidence(eid, "commit_author_on_company_repo", repo.Key, PtsContributor-1, src)
	}
	stats["placeholder"] = true
	eid, err := linkEmail(out, 0, email, stats)
	if err != nil {
		return err
	}
	return out.Evidence(eid, "commit_author_on_company_repo", repo.Key, 0, src)
}

// internalCompanyHost reports a machine-local host with a label (not the
// last) equal to a seed-domain label or a strong company name variant.
func internalCompanyHost(env *engine.Env, host string) bool {
	labels := strings.Split(strings.ToLower(host), ".")
	if len(labels) < 2 {
		return false
	}
	want := map[string]bool{}
	for _, d := range env.Run.Config.SeedDomains() {
		if l, _, ok := strings.Cut(d, "."); ok {
			want[l] = true
		}
	}
	for _, v := range names.CompanyVariants(env.Run.Config.Company, env.Run.Config.SeedDomains()) {
		if v.Slug && !v.Weak {
			want[strings.ToLower(v.Value)] = true
		}
	}
	for _, l := range labels[:len(labels)-1] {
		if want[l] {
			return true
		}
	}
	return false
}

func keysOf(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// EmailFormat is a finalizer: it infers the company's email format from known
// (person, company email) pairs, falling back to a pattern reported by Hunter,
// and generates a candidate work address for every affiliated person without one.
// Generated addresses carry no points; they exist to drive account lookups.
func EmailFormat(_ context.Context, env *engine.Env) (int, error) {
	s := env.Store
	persons, err := s.Entities(KPerson)
	if err != nil {
		return 0, err
	}
	samples := map[string]people.Name{}
	domainVotes := map[string]int{}
	hasReal := map[int64]bool{}
	for _, p := range persons {
		n := people.Name{First: str(p.Data, "first"), Last: str(p.Data, "last")}
		ids, err := s.Neighbors(p.ID, "has_email")
		if err != nil {
			return 0, err
		}
		for _, id := range ids {
			em, err := s.Entity(id)
			if err != nil || boolean(em.Data, "generated") {
				continue
			}
			local, dom, _ := strings.Cut(em.Key, "@")
			if !env.Run.Config.IsSeedDomain(dom) {
				continue
			}
			hasReal[p.ID] = true
			samples[local] = n
			domainVotes[names.Registrable(dom)]++
		}
	}
	votes := people.InferFormat(samples)
	pattern, support := "", ""
	if len(votes) > 0 && votes[0].Count >= 2 && votes[0].Share >= 0.5 {
		pattern = votes[0].Pattern
		support = fmt.Sprintf("%d of %d known addresses", votes[0].Count, len(samples))
	} else if hp, _ := s.Meta("hunter_pattern"); hp != "" {
		pattern, support = hp, "reported by Hunter"
	}
	vj, _ := json.Marshal(votes)
	_ = s.SetMeta("email_format_votes", string(vj))
	if pattern == "" {
		_ = s.SetMeta("email_format", "")
		return 0, nil
	}
	_ = s.SetMeta("email_format", pattern+" ("+support+")")
	domain := ""
	for d, n := range domainVotes {
		if n > domainVotes[domain] {
			domain = d
		}
	}
	if domain == "" {
		if ds := env.Run.Config.SeedDomains(); len(ds) > 0 {
			domain = ds[0]
		}
	}
	created := 0
	for _, p := range persons {
		if hasReal[p.ID] {
			// A real address supersedes guesses made before it was known.
			ids, _ := s.Neighbors(p.ID, "has_email")
			for _, id := range ids {
				if em, err := s.Entity(id); err == nil && boolean(em.Data, "generated") {
					if _, err := s.SetEdge(p.ID, id, "has_email", false); err != nil {
						return created, err
					}
				}
			}
			continue
		}
		if p.Points < engine.Possible {
			continue
		}
		local := people.Local(pattern, people.Name{First: str(p.Data, "first"), Last: str(p.Data, "last")})
		if local == "" {
			continue
		}
		addr := local + "@" + domain
		if existing, err := s.Lookup(KEmail, "", addr); err != nil {
			return created, err
		} else if existing != 0 {
			if em, err := s.Entity(existing); err == nil && !boolean(em.Data, "generated") {
				continue // a real address that belongs to someone else (or nobody yet)
			}
		}
		id, isNew, err := s.UpsertEntity(KEmail, "", addr, addr, map[string]any{"generated": true, "pattern": pattern}, p.Depth+1)
		if err != nil {
			return created, err
		}
		if isNew {
			created++
		}
		if err := s.AddEdge(p.ID, id, "has_email"); err != nil {
			return created, err
		}
		if err := s.AddEvidence(store.Evidence{EntityID: id, Collector: "email_format", Feature: "generated_from_format", Value: pattern}); err != nil {
			return created, err
		}
	}
	return created, nil
}

// linkedinSlug extracts the profile slug from a linkedin.com/in/ URL.
func linkedinSlug(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !strings.HasSuffix(strings.ToLower(u.Host), "linkedin.com") {
		return ""
	}
	parts := strings.FieldsFunc(u.Path, func(r rune) bool { return r == '/' })
	if len(parts) >= 2 && parts[0] == "in" {
		s, _ := url.PathUnescape(parts[1])
		return strings.ToLower(s)
	}
	return ""
}
