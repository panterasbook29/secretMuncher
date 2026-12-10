package collectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/keys"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Repo scopes: why a repository is collected. Only company repos carry
// affiliation points; the others are in scope because of who wrote them.
const (
	ScopeCompany   = "company"            // owned by a company org or account
	ScopeEmployee  = "employee"           // owned by an employee's personal account
	ScopeWorkEmail = "work_email_commits" // someone committed to it with a company address
	ScopeGist      = "gist"               // an employee's gist
	ScopeWiki      = "wiki"               // wiki of a company repo
	ScopeMention   = "mentions_domain"    // code search hit only, not cloned
)

// RepoScope returns the collection scope of a repo entity ("" = out of scope).
func RepoScope(e store.Entity) string {
	if e.Kind != KRepo {
		return ""
	}
	if s := str(e.Data, "scope"); s != "" && s != ScopeCompany {
		return s
	}
	if e.Platform == "github" && e.Points >= engine.Probable {
		return ScopeCompany
	}
	return str(e.Data, "scope")
}

// setScope records why a repo is collected, never overriding a stronger scope
// (a company repo stays company even if an employee also committed to it).
func setScope(env *engine.Env, out *engine.Out, id int64, scope string) error {
	scopeMu.Lock()
	defer scopeMu.Unlock()
	cur, err := env.Store.Entity(id)
	if err != nil {
		return err
	}
	if have := RepoScope(cur); have != "" && have != ScopeMention && have != ScopeWorkEmail {
		return nil
	}
	if RepoScope(cur) == ScopeWorkEmail && scope == ScopeMention {
		return nil
	}
	if _, err = out.Entity(KRepo, cur.Platform, cur.Key, "", map[string]any{"scope": scope}); err != nil {
		return err
	}
	return rescope(env, out, cur, scope)
}

// scopeMu makes the read-compare-write in setScope and upgradeToCompany atomic.
var scopeMu sync.Mutex

// mirrorJobs are the jobs that depend on how a repo was scoped when mirrored.
var mirrorJobs = []string{"code_mirror", "scan_gitleaks", "scan_trufflehog"}

// upgradeToCompany is called when a repo turns out to be company owned. If it
// was already mirrored under a weaker scope (found first by commit search or
// as an employee repo), it is mirrored and scanned again: company repos also
// get PR heads, recovered history, the wiki and TruffleHog.
func upgradeToCompany(env *engine.Env, out *engine.Out, id int64) error {
	scopeMu.Lock()
	defer scopeMu.Unlock()
	cur, err := env.Store.Entity(id)
	if err != nil {
		return err
	}
	return rescope(env, out, cur, ScopeCompany)
}

// rescope re-queues the mirror and scans of a repo that was already mirrored
// (or skipped) under a different scope. A mirror still running notices the
// change itself when it saves (see CodeMirror). The caller holds scopeMu.
func rescope(env *engine.Env, out *engine.Out, cur store.Entity, scope string) error {
	if ms := str(cur.Data, "mirrored_scope"); ms == "" || ms == scope {
		return nil
	}
	if _, err := out.Entity(KRepo, cur.Platform, cur.Key, "", map[string]any{"mirror": "stale"}); err != nil {
		return err
	}
	return env.Store.ResetJobs(cur.ID, mirrorJobs...)
}

// employeeAccount is a personal GitHub account worth collecting: probable or
// better affiliation (linked to an employee, org member, or commits with a
// company address) and a user, not an org.
func employeeAccount(e store.Entity) bool {
	return e.Kind == KAccount && e.Platform == "github" && e.Points >= engine.Probable &&
		boolean(e.Data, "exists") && str(e.Data, "gh_type") == "User"
}

// GHAccountRepos lists the public repos and gists of employee accounts.
type GHAccountRepos struct{}

func (GHAccountRepos) Name() string { return "gh_account_repos" }

func (GHAccountRepos) Accepts(_ *engine.Env, e store.Entity) bool { return employeeAccount(e) }

func (GHAccountRepos) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	login := url.PathEscape(e.Key)
	truncated, err := env.GitHub.Paginate(ctx, "/users/"+login+"/repos?type=owner&per_page=100", 10, func(p github.Page) error {
		for _, raw := range p.Items {
			var r struct {
				FullName      string `json:"full_name"`
				Fork          bool   `json:"fork"`
				Archived      bool   `json:"archived"`
				Size          int    `json:"size"`
				Language      string `json:"language"`
				PushedAt      string `json:"pushed_at"`
				DefaultBranch string `json:"default_branch"`
				Description   string `json:"description"`
				HTMLURL       string `json:"html_url"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				return err
			}
			id, err := out.Entity(KRepo, "github", strings.ToLower(r.FullName), r.FullName, map[string]any{
				"fork": r.Fork, "archived": r.Archived, "size_kb": r.Size, "language": r.Language,
				"pushed_at": r.PushedAt, "default_branch": r.DefaultBranch, "description": r.Description, "url": r.HTMLURL,
			})
			if err != nil {
				return err
			}
			if err := setScope(env, out, id, ScopeEmployee); err != nil {
				return err
			}
			if err := out.Evidence(id, "owned_by_employee_account", e.Key, 0, p.URL); err != nil {
				return err
			}
			if err := out.Edge(e.ID, id, "owns"); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if truncated {
		out.Gap("account:github:"+e.Key, "repo listing capped at 1000")
	}
	truncated, err = env.GitHub.Paginate(ctx, "/users/"+login+"/gists?per_page=100", 10, func(p github.Page) error {
		for _, raw := range p.Items {
			var g struct {
				ID          string                     `json:"id"`
				PullURL     string                     `json:"git_pull_url"`
				Description string                     `json:"description"`
				UpdatedAt   string                     `json:"updated_at"`
				HTMLURL     string                     `json:"html_url"`
				Files       map[string]json.RawMessage `json:"files"`
			}
			if err := json.Unmarshal(raw, &g); err != nil {
				return err
			}
			if g.ID == "" || g.PullURL == "" {
				continue
			}
			label := e.Key + "/" + g.ID
			if g.Description != "" {
				label += " (" + clipText(g.Description, 60) + ")"
			}
			id, err := out.Entity(KRepo, "gist", g.ID, label, map[string]any{
				"scope": ScopeGist, "clone_url": g.PullURL, "pushed_at": g.UpdatedAt, "url": g.HTMLURL,
				"files": len(g.Files), "owner": e.Key,
			})
			if err != nil {
				return err
			}
			if err := out.Edge(e.ID, id, "owns"); err != nil {
				return err
			}
		}
		return nil
	})
	if truncated {
		out.Gap("account:github:"+e.Key, "gist listing capped at 1000")
	}
	return err
}

func clipText(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

func cloneURL(e store.Entity) string {
	if u := str(e.Data, "clone_url"); u != "" {
		return u
	}
	return CloneBase + e.Key + ".git"
}

// MirrorFull creates or refreshes a bare mirror with every blob, so scanners can
// read all history. A blobless mirror left by git_authors is replaced. pulls also
// fetches pull request heads (commits pushed to PRs, merged or not).
// defaultBranch is used for HEAD when the remote does not report it.
func MirrorFull(ctx context.Context, dst, cloneURL string, pulls bool, defaultBranch string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Minute)
	defer cancel()
	git := func(dir string, args ...string) error {
		cmd := gitCmd(ctx, dir, args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
		}
		return nil
	}
	// A blobless mirror (from git_authors) is replaced: converting one in place
	// with fetch --refetch left objects missing in practice.
	if _, err := os.Stat(filepath.Join(dst, "HEAD")); err == nil && (isPartial(ctx, dst) || hasPromisorPack(dst)) {
		if err := os.RemoveAll(dst); err != nil {
			return err
		}
	}
	if _, err := os.Stat(filepath.Join(dst, "HEAD")); err != nil {
		_ = os.RemoveAll(dst)
		if err := os.MkdirAll(dst, 0o750); err != nil {
			return err
		}
		if err := git(dst, "init", "--quiet", "--bare"); err != nil {
			return err
		}
		if err := git(dst, "remote", "add", "origin", cloneURL); err != nil {
			return err
		}
	}
	args := []string{"fetch", "--quiet", "--prune", "--no-tags"}
	args = append(args, "origin", "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*")
	if pulls {
		args = append(args, "+refs/pull/*/head:refs/pull/*/head")
	}
	if err := git(dst, args...); err != nil {
		if strings.Contains(err.Error(), "Repository not found") || strings.Contains(err.Error(), "not found") && strings.Contains(err.Error(), "remote:") {
			_ = os.RemoveAll(dst)
			return fmt.Errorf("%w: %v", ErrRepoGone, err)
		}
		return err
	}
	// Point HEAD at the remote default branch so HEAD-based checks work.
	head := ""
	if b, err := gitCmd(ctx, dst, "ls-remote", "--symref", "origin", "HEAD").Output(); err == nil {
		// Only the "ref: <target>\tHEAD" line: a non-bare source also lists
		// refs/remotes/origin/HEAD, which must not win.
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(strings.TrimPrefix(l, "ref: ")); strings.HasPrefix(l, "ref: ") && len(f) == 2 && f[1] == "HEAD" {
				head = f[0]
				break
			}
		}
	}
	if head == "" && defaultBranch != "" {
		head = "refs/heads/" + defaultBranch
	}
	if head != "" && strings.HasPrefix(head, "refs/heads/") {
		_ = git(dst, "symbolic-ref", "HEAD", head)
	}
	return nil
}

// MentionConfigPath matches config and credential file paths: a code-search
// hit in one makes the repo a lead (report), and such paths are recorded
// first (GHCodeSearch).
var MentionConfigPath = regexp.MustCompile(`(?i)\.(tf|tfvars|env|ini|cfg|conf|bru|properties|npmrc|pypirc|netrc|gitconfig|pgpass|htpasswd|s3cfg|kdbx|ovpn|rdp|pem|key|pfx|p12|sql|bak|dump)$|(^|/)\.(env|npmrc|pypirc|netrc|gitconfig|git-credentials|pgpass|s3cfg|dockercfg)|(^|/)(deploy|config|settings|staging|prod|production|secrets?|credentials?|appsettings|application|values|vault|wp-config)[^/]*\.(json|ya?ml|toml|php|py|xml)$|docker-compose|(^|/)\.ssh/|(^|/)id_(rsa|ed25519)`)

// workCopyOf returns the repos that make mirroring e (a work_email repo)
// redundant: for every company-address commit commit search found in e (data
// work_shas), another repo that commit search also found it in and that is
// already fully mirrored. "" when a commit is in no mirrored repo, when the
// recorded commits were capped (work_shas_capped), or when none were recorded
// (older runs). Only finished mirrors count: one that is pending may still
// fail, and then nothing would hold the commit.
func workCopyOf(st *store.Store, e store.Entity) (string, error) {
	shas, _ := e.Data["work_shas"].(map[string]any)
	if len(shas) == 0 || boolean(e.Data, "work_shas_capped") {
		return "", nil
	}
	repos, err := st.Entities(KRepo)
	if err != nil {
		return "", err
	}
	var full []store.Entity
	for _, r := range repos {
		if r.ID != e.ID && str(r.Data, "mirror") == "full" && !boolean(r.Data, "private") && r.Data["exists"] != false {
			if rs, _ := r.Data["work_shas"].(map[string]any); len(rs) > 0 {
				full = append(full, r)
			}
		}
	}
	sort.Slice(full, func(a, b int) bool { return full[a].ID < full[b].ID })
	by := map[string]bool{}
	for sha := range shas {
		found := ""
		for _, r := range full {
			if rs, _ := r.Data["work_shas"].(map[string]any); rs[sha] != nil {
				found = r.Key
				break
			}
		}
		if found == "" {
			return "", nil // a commit no mirrored repo holds
		}
		by[found] = true
	}
	return strings.Join(sortedSet(by), ", "), nil
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// requeueCopies re-queues the mirror jobs of repos skipped as copies of key,
// once key itself is no longer mirrored (e.g. a re-mirror after a scope change
// was skipped).
func requeueCopies(st *store.Store, key string) error {
	repos, err := st.Entities(KRepo)
	if err != nil {
		return err
	}
	for _, r := range repos {
		for _, k := range strings.Split(str(r.Data, "copy_of"), ", ") {
			if k == key && str(r.Data, "mirror") == "skipped" {
				if err := st.ResetJobs(r.ID, mirrorJobs...); err != nil {
					return err
				}
				break
			}
		}
	}
	return nil
}

func hasPromisorPack(dir string) bool {
	m, _ := filepath.Glob(filepath.Join(dir, "objects", "pack", "*.promisor"))
	return len(m) > 0
}

// ErrRepoGone means the remote no longer serves the repository.
var ErrRepoGone = errors.New("repository not found")

func isPartial(ctx context.Context, dir string) bool {
	b, _ := gitCmd(ctx, dir, "config", "--get", "remote.origin.partialclonefilter").Output()
	return strings.TrimSpace(string(b)) != ""
}

var reSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// FetchCommit pulls one commit by SHA into a private ref. GitHub serves
// unreachable commits (force-pushed over, deleted branches) until GC.
func FetchCommit(ctx context.Context, dir, sha string) error {
	if !reSHA.MatchString(sha) {
		return fmt.Errorf("not a commit SHA: %q", sha)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := gitCmd(ctx, dir, "fetch", "--quiet", "--no-tags", "origin", sha+":refs/muncher/recovered/"+sha)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// Run-wide mirror budget. Company repos only count against the disk budget,
// so other scopes cannot crowd them out. A repo over budget is skipped with a
// gap and retried on the next run, so raising a limit picks it up.
type mirrorBudget struct {
	MaxMirrors    int     // full mirrors of non-company repos
	MaxThirdParty int     // of those, repos found only by work-email commits
	MaxKB         float64 // total size of all mirrors
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(keys.Get(name)); err == nil && n > 0 {
		return n
	}
	return def
}

func budgetFromEnv() mirrorBudget {
	return mirrorBudget{
		MaxMirrors:    envInt("MUNCHER_MAX_MIRRORS", 1000),
		MaxThirdParty: envInt("MUNCHER_MAX_THIRD_PARTY", 200),
		MaxKB:         float64(envInt("MUNCHER_MAX_TOTAL_GB", 100)) * 1024 * 1024,
	}
}

var (
	budgetMu sync.Mutex
	// inFlight are mirrors started but not yet recorded, counted against the
	// budget so parallel workers cannot overshoot it.
	inFlight = map[int64]struct {
		scope string
		kb    float64
	}{}
)

// reserveMirror checks the budget for a new mirror of e and reserves room for
// it. The returned func releases the reservation once the mirror is recorded.
func reserveMirror(s *store.Store, e store.Entity, scope string, kb float64) (func(), error) {
	if str(e.Data, "mirror_path") != "" {
		return func() {}, nil // already mirrored: updating it costs nothing new
	}
	b := budgetFromEnv()
	budgetMu.Lock()
	defer budgetMu.Unlock()
	count, total, err := s.MirrorStats()
	if err != nil {
		return nil, err
	}
	for _, f := range inFlight {
		count[f.scope]++
		total += f.kb
	}
	// Company repos and their wikis are limited only by disk.
	others := 0
	for sc, n := range count {
		if sc != ScopeCompany && sc != ScopeWiki {
			others += n
		}
	}
	switch {
	case total+kb > b.MaxKB:
		return nil, fmt.Errorf("%w: mirrors would pass MUNCHER_MAX_TOTAL_GB (%.0f GB)", engine.ErrOverBudget, b.MaxKB/1024/1024)
	case scope != ScopeCompany && scope != ScopeWiki && others >= b.MaxMirrors:
		return nil, fmt.Errorf("%w: %d non-company mirrors reached MUNCHER_MAX_MIRRORS", engine.ErrOverBudget, others)
	case scope == ScopeWorkEmail && count[ScopeWorkEmail] >= b.MaxThirdParty:
		return nil, fmt.Errorf("%w: %d work-email-commit repos reached MUNCHER_MAX_THIRD_PARTY", engine.ErrOverBudget, count[ScopeWorkEmail])
	}
	inFlight[e.ID] = struct {
		scope string
		kb    float64
	}{scope, kb}
	return func() {
		budgetMu.Lock()
		delete(inFlight, e.ID)
		budgetMu.Unlock()
	}, nil
}

func maxRepoKB() float64 {
	mb := 1024.0
	if v, err := strconv.ParseFloat(keys.Get("MUNCHER_MAX_REPO_MB"), 64); err == nil && v > 0 {
		mb = v
	}
	return mb * 1024
}

// CodeMirror makes a full mirror of every in-scope repo, gist and wiki. For
// company repos it also fetches PR heads and recovers force-pushed and deleted
// branch history from the repository activity API. Forks without commits of
// their own are skipped.
type CodeMirror struct{}

func (CodeMirror) Name() string { return "code_mirror" }

func (CodeMirror) Accepts(_ *engine.Env, e store.Entity) bool {
	switch RepoScope(e) {
	case ScopeCompany, ScopeEmployee, ScopeWorkEmail, ScopeGist, ScopeWiki:
		return true
	}
	return false
}

func (CodeMirror) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	scope := RepoScope(e)
	subject := "repo:" + e.Platform + ":" + e.Key
	// mirrored_scope is recorded on every exit, skips included, so a later
	// scope change re-queues this job (rescope). The scope itself is never
	// written here: it may have been raised while this job ran.
	// skip_reason and copy_of start as null (json_patch removes them), so an
	// earlier skip never outlives this run's outcome.
	data := map[string]any{"mirrored_scope": scope, "skip_reason": nil, "copy_of": nil}
	// neverMirrored: no repo can be a copy of this one (copy_of names full
	// mirrors only), so there are no copies to re-queue.
	neverMirrored := false
	// saveLocked writes data; the caller holds scopeMu.
	saveLocked := func() error {
		cur, err := env.Store.Entity(e.ID)
		if err != nil {
			return err
		}
		if RepoScope(cur) != scope {
			if data["mirror"] == "full" {
				data["mirror"] = "stale"
			}
			if err := env.Store.ResetJobs(e.ID, mirrorJobs...); err != nil {
				return err
			}
		}
		if _, err = out.Entity(KRepo, e.Platform, e.Key, "", data); err != nil {
			return err
		}
		if data["mirror"] != "full" && !neverMirrored {
			return requeueCopies(env.Store, e.Key)
		}
		return nil
	}
	save := func() error {
		scopeMu.Lock()
		defer scopeMu.Unlock()
		return saveLocked()
	}
	if e.Platform == "github" && scope != ScopeWiki {
		var r struct {
			Size          float64 `json:"size"`
			Fork          bool    `json:"fork"`
			DefaultBranch string  `json:"default_branch"`
			Archived      bool    `json:"archived"`
			HasWiki       bool    `json:"has_wiki"`
			Private       bool    `json:"private"`
			Visibility    string  `json:"visibility"`
			CreatedAt     string  `json:"created_at"`
			Parent        *struct {
				FullName      string `json:"full_name"`
				DefaultBranch string `json:"default_branch"`
			} `json:"parent"`
		}
		if _, err := env.GitHub.GetJSON(ctx, "/repos/"+e.Key, &r); errors.Is(err, github.ErrNotFound) {
			data["exists"] = false
			return save()
		} else if err != nil {
			return err
		}
		data["size_kb"], data["fork"], data["default_branch"], data["archived"], data["has_wiki"] = r.Size, r.Fork, r.DefaultBranch, r.Archived, r.HasWiki
		if r.CreatedAt != "" {
			data["created_at"] = r.CreatedAt
		}
		if r.Private || (r.Visibility != "" && r.Visibility != "public") {
			// Readable only with the operator's token: not public exposure,
			// and never cloned.
			data["private"], data["mirror"], data["skip_reason"] = true, "skipped", "private repository (visible only to the scanning token)"
			return save()
		}
		if r.Size > maxRepoKB() {
			data["mirror"] = "skipped"
			out.Gap(subject, fmt.Sprintf("not mirrored: %.0f MB is over MUNCHER_MAX_REPO_MB", r.Size/1024))
			return save()
		}
		if r.Fork && r.Parent != nil {
			owner, _, _ := strings.Cut(e.Key, "/")
			var cmp struct {
				AheadBy int `json:"ahead_by"`
			}
			path := "/repos/" + r.Parent.FullName + "/compare/" + url.PathEscape(r.Parent.DefaultBranch) + "..." + url.PathEscape(owner) + ":" + url.PathEscape(r.DefaultBranch)
			if _, err := env.GitHub.GetJSON(ctx, path, &cmp); err == nil {
				data["parent"], data["ahead_by"] = r.Parent.FullName, cmp.AheadBy
				if cmp.AheadBy == 0 {
					data["mirror"] = "skipped"
					data["skip_reason"] = "fork with no commits of its own"
					return save()
				}
			}
		}
	}
	if boolean(e.Data, "private") {
		data["mirror"], data["skip_reason"] = "skipped", "private repository (visible only to the scanning token)"
		return save()
	}
	if scope == ScopeWorkEmail && boolean(data, "fork") {
		data["mirror"], data["skip_reason"] = "skipped", "fork (commit search lists every fork holding a commit; the upstream is scanned)"
		return save()
	}
	if scope == ScopeWorkEmail {
		// Decide on the current commits and write the decision under the
		// lock GHCommitEmail holds while it adds commits, so a commit that
		// lands meanwhile either is seen here or re-queues this job.
		skipped, err := func() (bool, error) {
			scopeMu.Lock()
			defer scopeMu.Unlock()
			cur, err := env.Store.Entity(e.ID)
			if err != nil {
				return false, err
			}
			by, err := workCopyOf(env.Store, cur)
			if err != nil || by == "" {
				return false, err
			}
			data["mirror"], data["copy_of"] = "skipped", by
			data["skip_reason"] = "copy: every company-address commit found here is already mirrored in " + by
			return true, saveLocked()
		}()
		if err != nil || skipped {
			return err
		}
	}
	kb, _ := data["size_kb"].(float64)
	if kb == 0 {
		kb, _ = e.Data["size_kb"].(float64)
	}
	release, err := reserveMirror(env.Store, e, scope, kb)
	if errors.Is(err, engine.ErrOverBudget) {
		// Record this outcome so an earlier copy note does not outlive it.
		data["mirror"], data["skip_reason"] = "skipped", err.Error()
		// reserveMirror refuses only a repo without a mirror_path.
		neverMirrored = true
		if serr := save(); serr != nil {
			return serr
		}
	}
	if err != nil {
		return err
	}
	defer release()
	dst := MirrorPath(env, e.Platform, e.Key)
	defer lockMirror(dst)()
	if err := MirrorFull(ctx, dst, cloneURL(e), scope == ScopeCompany, str(data, "default_branch")); errors.Is(err, ErrRepoGone) {
		data["exists"], data["mirror"], data["skip_reason"] = false, "skipped", "repository deleted or made private"
		return save()
	} else if err != nil {
		return err
	}
	data["mirror"], data["mirror_path"] = "full", dst
	if scope == ScopeCompany && e.Platform == "github" {
		rec, gone, truncated, err := recoverActivity(ctx, env, e.Key, dst)
		if err != nil {
			out.Gap(subject, "activity API (force pushes, deleted branches): "+err.Error())
		}
		if truncated {
			out.Gap(subject, "activity API: read the newest 500 events only; older force pushes and deleted branches were not checked")
		}
		data["recovered_commits"], data["unrecoverable_commits"] = rec, gone
		if b, _ := data["has_wiki"].(bool); b {
			if err := addWiki(ctx, out, e); err != nil {
				return err
			}
		}
	}
	return save()
}

// recoverActivity fetches the commits that force pushes and branch deletions
// left behind.
func recoverActivity(ctx context.Context, env *engine.Env, full, dir string) (recovered, gone int, truncated bool, err error) {
	shas := map[string]bool{}
	truncated, err = env.GitHub.Paginate(ctx, "/repos/"+full+"/activity?per_page=100", 5, func(p github.Page) error {
		for _, raw := range p.Items {
			var a struct {
				Before string `json:"before"`
				Type   string `json:"activity_type"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return err
			}
			if (a.Type == "force_push" || a.Type == "branch_deletion") && reSHA.MatchString(a.Before) && strings.Trim(a.Before, "0") != "" {
				shas[a.Before] = true
			}
		}
		return nil
	})
	for sha := range shas {
		if hasCommit(ctx, dir, sha) {
			continue
		}
		if FetchCommit(ctx, dir, sha) == nil {
			recovered++
		} else {
			gone++
		}
	}
	return recovered, gone, truncated, err
}

func hasCommit(ctx context.Context, dir, sha string) bool {
	return gitCmd(ctx, dir, "cat-file", "-e", sha+"^{commit}").Run() == nil
}

// WikiSuffix marks a wiki's entity key. A repo name cannot contain '#'.
const WikiSuffix = "#wiki"

func addWiki(ctx context.Context, out *engine.Out, e store.Entity) error {
	u := strings.TrimSuffix(cloneURL(e), ".git") + ".wiki.git"
	lctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if gitCmd(lctx, "", "ls-remote", "--heads", u).Run() != nil {
		return nil // wiki enabled but never written
	}
	id, err := out.Entity(KRepo, "github", e.Key+WikiSuffix, e.Label+" (wiki)", map[string]any{"scope": ScopeWiki, "clone_url": u})
	if err != nil {
		return err
	}
	return out.Edge(e.ID, id, "wiki")
}

// Scanner is one secret scanner run as a collector over full mirrors.
type Scanner struct {
	Tool string // gitleaks | trufflehog
}

func (s Scanner) Name() string { return "scan_" + s.Tool }

func (s Scanner) Accepts(_ *engine.Env, e store.Entity) bool {
	if e.Kind != KRepo || str(e.Data, "mirror") != "full" {
		return false
	}
	// TruffleHog cannot limit a scan to some authors, and third-party repos
	// are only in scope for the company's own commits.
	return !(s.Tool == "trufflehog" && RepoScope(e) == ScopeWorkEmail)
}

func (s Scanner) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	envVar := "MUNCHER_" + strings.ToUpper(s.Tool)
	bin, err := scan.Find(s.Tool, envVar)
	if err != nil {
		return fmt.Errorf("%w: %v", engine.ErrNotConfigured, err)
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
		allowed = map[string]bool{}
		ev, _ := env.Store.Evidence(e.ID)
		for _, x := range ev {
			if x.Feature == "employee_commit_with_company_email" {
				a := strings.ToLower(x.Value)
				if !allowed[a] {
					allowed[a] = true
					authors = append(authors, a)
				}
			}
		}
	}
	var fs []scan.Finding
	switch s.Tool {
	case "gitleaks":
		fs, err = scan.Gitleaks(ctx, bin, dir, work, authors)
	case "trufflehog":
		if err := aliasRefs(ctx, dir, true); err != nil {
			return err
		}
		fs, err = scan.Trufflehog(ctx, bin, dir)
		_ = aliasRefs(context.WithoutCancel(ctx), dir, false)
	default:
		return fmt.Errorf("unknown scanner %q", s.Tool)
	}
	if err != nil {
		return err
	}
	added, dropped := 0, 0
	for _, f := range fs {
		if allowed != nil && !allowed[f.Email] {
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

func aliasRefs(ctx context.Context, dir string, on bool) error {
	src := []string{"refs/pull/", "refs/muncher/"}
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
			case h.unknown:
			case bytes.Contains(h.body, []byte(f.Secret)) || (f.Match != "" && !strings.HasSuffix(f.Match, "…") && bytes.Contains(h.body, []byte(f.Match))):
				inHead = 1
			default:
				inHead = 0
			}
		}
		ctxPath := ""
		if f.Commit != "" && f.File != "" && written[f.SecretHash] < maxContextPerSecret {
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

// findingExtra keeps scanner details the triage rules use.
func findingExtra(f scan.Finding) string {
	if f.Decoder == "" && f.RawV2 == "" {
		return ""
	}
	b, _ := json.Marshal(map[string]string{"decoder": f.Decoder, "raw_v2": f.RawV2})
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

func readHeadFile(ctx context.Context, dir, file string) (h struct {
	body    []byte
	missing bool
	unknown bool
}) {
	n := blobSize(ctx, dir, "HEAD:"+file)
	switch {
	case n < 0:
		h.missing = true
	case n > maxBlobBytes:
		h.unknown = true
	default:
		b, err := gitCmd(ctx, dir, "cat-file", "blob", "HEAD:"+file).Output()
		if err != nil {
			h.unknown = true
		}
		h.body = b
	}
	return h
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

// GHCodeSearch finds code anywhere on GitHub that mentions a company domain.
// Hits are leads (third-party repos, leaked configs, employee projects): they
// are recorded with their paths but not cloned.
type GHCodeSearch struct{}

func (GHCodeSearch) Name() string { return "gh_code_search" }

func (GHCodeSearch) Accepts(_ *engine.Env, e store.Entity) bool {
	return e.Kind == KDomain && isSeed(e)
}

// GitHub only indexes files under 384 KB, so code search slices by size
// (the size: qualifier, in bytes) over that range.
const codeSearchMaxSize = 384 * 1024

// codeSearchBudget caps the requests one domain's code search may spend
// (search allows 10 a minute, so the default is about 15 minutes).
func codeSearchBudget() int { return envInt("MUNCHER_CODE_SEARCH_REQUESTS", 150) }

func (GHCodeSearch) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	if !env.GitHub.Authenticated() {
		return fmt.Errorf("%w: GitHub code search needs a token", engine.ErrNotConfigured)
	}
	subject := "domain:" + e.Key
	type hit struct {
		paths   []string
		private bool
	}
	hits := map[string]*hit{}
	seen := map[string]bool{}
	read := 0
	res, err := slicedSearch{
		Path: "/search/code", Query: `"` + e.Key + `"`, Slice: sizeSlice,
		Lo: 0, Hi: codeSearchMaxSize, Budget: codeSearchBudget(),
		Page: func(p github.Page) error {
			for _, raw := range p.Items {
				var it struct {
					Path       string `json:"path"`
					Repository struct {
						FullName string `json:"full_name"`
						Private  bool   `json:"private"`
					} `json:"repository"`
				}
				if err := json.Unmarshal(raw, &it); err != nil {
					return err
				}
				k := strings.ToLower(it.Repository.FullName)
				if seen[k+"\x00"+it.Path] {
					continue
				}
				seen[k+"\x00"+it.Path] = true
				read++
				if hits[k] == nil {
					hits[k] = &hit{}
				}
				hits[k].paths = append(hits[k].paths, it.Path)
				hits[k].private = hits[k].private || it.Repository.Private
			}
			return nil
		},
	}.Run(ctx, env.GitHub)
	if err != nil {
		return err
	}
	total := res.Total
	if res.OutOfFunds {
		out.Gap(subject, fmt.Sprintf("code search stopped at the budget of %d requests (MUNCHER_CODE_SEARCH_REQUESTS)", codeSearchBudget()))
	}
	if res.Incomplete {
		out.Gap(subject, "code search returned incomplete_results (GitHub timed out on part of the index)")
	}
	if read < total {
		out.Gap(subject, fmt.Sprintf("code search read %d of about %d hits", read, total))
	}
	for full, h := range hits {
		data := map[string]any{"domain_hits": len(h.paths)}
		if h.private {
			data["private"] = true // seen only because the token can read it
		}
		id, err := out.Entity(KRepo, "github", full, full, data)
		if err != nil {
			return err
		}
		if err := setScope(env, out, id, ScopeMention); err != nil {
			return err
		}
		// Config-looking paths first, so the cap never hides the lead.
		sort.SliceStable(h.paths, func(a, b int) bool {
			return MentionConfigPath.MatchString(h.paths[a]) && !MentionConfigPath.MatchString(h.paths[b])
		})
		for i, p := range h.paths {
			if i >= 20 {
				break
			}
			if err := out.Evidence(id, "code_mentions_domain", e.Key+":"+p, 0, "https://github.com/"+full+"/blob/HEAD/"+p); err != nil {
				return err
			}
		}
	}
	env.Log.Info("code search", "domain", e.Key, "hits", total, "read", read, "repos", len(hits), "requests", res.Requests)
	return nil
}
