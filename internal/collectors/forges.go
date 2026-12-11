package collectors

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/forge"
	"github.com/panterasbook29/secretMuncher/internal/forge/bitbucket"
	"github.com/panterasbook29/secretMuncher/internal/forge/gitea"
	"github.com/panterasbook29/secretMuncher/internal/forge/gitlab"
	"github.com/panterasbook29/secretMuncher/internal/forge/hf"
	"github.com/panterasbook29/secretMuncher/internal/keys"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// The other forges (forges/SPEC.md): GitLab.com, Codeberg, Bitbucket Cloud and
// the Hugging Face Hub. Each one is a source of its own, named like its
// platform, so --disable gitlab turns off every GitLab request.
const (
	SrcGitLab      = "gitlab"
	SrcCodeberg    = "codeberg"
	SrcBitbucket   = "bitbucket"
	SrcHuggingFace = "huggingface"
)

// PtsLinksCompanyGitHubOrg: a Hugging Face org whose socials name a company
// GitHub org. Self-declared, like a website on a seed domain (REVIEW C11).
const PtsLinksCompanyGitHubOrg = PtsDomainMatch

func init() {
	register(GitLabGroups{}, GitLabGroupProjects{}, GitLabUserProjects{},
		CodebergOrgs{}, CodebergRepos{},
		BitbucketWorkspaces{}, BitbucketRepos{},
		HFOrgs{}, HFOrgRepos{}, HFUserRepos{})
}

// Data keys shared by the forge collectors.
const (
	// forgeProfileKey marks an org whose forge profile was read ("done") or
	// deliberately left unread ("row": a search hit whose name does not
	// match). Orgs without it get profiled by the org collector.
	forgeProfileKey = "forge_profile"
	// forkKnownKey: the repo's fork status came from the forge. GitLab list
	// answers omit it, so the mirror hook asks for it.
	forkKnownKey = "fork_known"
)

// ---- clients and budgets --------------------------------------------------

// forgeBudgets keeps one fetch.Budget per run and meta key: two Budget values
// on one key can refuse a take that would fit (F3 note).
var forgeBudgets sync.Map // "<run path>|<key>|<max>" -> *fetch.Budget

func forgeBudget(env *engine.Env, platform, envVar string, def int) *fetch.Budget {
	limit := int64(envInt(envVar, def))
	key := "forge_requests_" + platform
	id := env.Run.Path + "|" + key + "|" + strconv.FormatInt(limit, 10)
	if b, ok := forgeBudgets.Load(id); ok {
		return b.(*fetch.Budget)
	}
	b, _ := forgeBudgets.LoadOrStore(id, fetch.NewBudget(env.Store, key, limit, envVar))
	return b.(*fetch.Budget)
}

// budgetGetter takes one request from the forge's run budget before every
// call (fetch's own retries of that call are not counted again). A refusal
// wraps engine.ErrOverBudget and fetch.ErrBudgetExhausted, with the
// variable's name in the text: the engine turns it into a skipped job and a
// gap, so a later run with a raised budget resumes.
type budgetGetter struct {
	g forge.Getter
	b *fetch.Budget
}

func (bg budgetGetter) Get(ctx context.Context, u string, h map[string]string) (*fetch.Response, error) {
	if err := bg.b.Take(1); err != nil {
		return nil, fmt.Errorf("%w: %w", engine.ErrOverBudget, err)
	}
	return bg.g.Get(ctx, u, h)
}

// pace sets the per-host interval for a public forge host with a strict
// anonymous limit (REVIEW C16). Test servers on other hosts are left alone.
func pace(env *engine.Env, base, host string, d time.Duration) {
	if hostOfURL(base) == host {
		env.HTTP.SetHostInterval(host, d)
	}
}

func hostOfURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func gitlabClient(env *engine.Env) (*gitlab.Client, error) {
	tok := keys.Get("GITLAB_TOKEN")
	def, every := 50, 60*time.Second
	if tok != "" {
		def, every = 2000, 500*time.Millisecond
	}
	pace(env, ForgeBases.GitLab, "gitlab.com", every)
	b := forgeBudget(env, SrcGitLab, "MUNCHER_GITLAB_REQUESTS", def)
	return gitlab.New(budgetGetter{env.HTTP, b}, ForgeBases.GitLab, tok)
}

func codebergClient(env *engine.Env) (*gitea.Client, error) {
	b := forgeBudget(env, SrcCodeberg, "MUNCHER_CODEBERG_REQUESTS", 500)
	return gitea.New(budgetGetter{env.HTTP, b}, ForgeBases.Codeberg)
}

func bitbucketClient(env *engine.Env) (*bitbucket.Client, error) {
	pace(env, ForgeBases.BitbucketAPI, "api.bitbucket.org", 60*time.Second)
	b := forgeBudget(env, SrcBitbucket, "MUNCHER_BITBUCKET_REQUESTS", 50)
	return bitbucket.New(budgetGetter{env.HTTP, b}, ForgeBases.BitbucketAPI)
}

func hfClient(env *engine.Env) (*hf.Client, error) {
	b := forgeBudget(env, SrcHuggingFace, "MUNCHER_HF_REQUESTS", 400)
	return hf.New(budgetGetter{env.HTTP, b}, ForgeBases.HuggingFace, keys.Get("HF_TOKEN"))
}

// stopErr reports an error that must end the job: a spent budget or a guard
// refusal (the engine skips the job and a later run resumes it), or the run
// itself ending. Other errors of one lookup become gaps.
func stopErr(ctx context.Context, err error) bool {
	return err != nil && (errors.Is(err, engine.ErrOverBudget) || errors.Is(err, fetch.ErrBudgetExhausted) ||
		errors.Is(err, fetch.ErrGuard) || ctx.Err() != nil)
}

// sourceOff is the error for work on a forge the operator turned off. The
// engine skips such a job and runs it again once the source is enabled.
func sourceOff(env *engine.Env, src string) error {
	if env.Run.Config.SourceEnabled(src) {
		return nil
	}
	return fmt.Errorf("%w: source %s is disabled (--enable %s to run it)", engine.ErrNotConfigured, src, src)
}

// ---- small helpers --------------------------------------------------------

func has(m map[string]any, k string) bool { _, ok := m[k]; return ok }

func intOf(m map[string]any, k string) int64 {
	switch v := m[k].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	}
	return 0
}

// apiName is the name to send to a forge API for an entity: the forge's own
// spelling when a collector saved it (keys are lower case), else forgeName.
func apiName(e store.Entity) string {
	return firstNonEmpty(str(e.Data, "login"), forgeName(e))
}

// forgeName is the entity's label when it is the key in its original case,
// else the key. Another collector may have labeled the entity with a display
// name, which is no forge path.
func forgeName(e store.Entity) string {
	if strings.EqualFold(e.Label, e.Key) {
		return e.Label
	}
	return e.Key
}

// forgeURL accepts a URL from a forge answer only on the forge's own origin
// (the scheme and host of base), with no userinfo, query or fragment, and
// with a path naming the thing itself (case-insensitive: GitLab and the Hub
// keep the owner's case). Anything else is dropped, so an answer can neither
// point a clone at another host nor smuggle a credential into git.
func forgeURL(raw, base, wantPath string) (string, bool) {
	u, err := url.Parse(raw)
	b, berr := url.Parse(base)
	if err != nil || berr != nil || raw == "" {
		return "", false
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" ||
		!strings.EqualFold(u.Scheme, b.Scheme) || !strings.EqualFold(u.Host, b.Host) {
		return "", false
	}
	if !strings.EqualFold(strings.TrimSuffix(u.Path, "/"), wantPath) {
		return "", false
	}
	return u.String(), true
}

func topSegment(p string) string { s, _, _ := strings.Cut(strings.ToLower(p), "/"); return s }

// ---- org attribution ------------------------------------------------------

// orgFacts are the attribution signals a forge shows for an org, group or
// workspace.
type orgFacts struct {
	login, name, description string
	sites                    []string // website and public email: self-declared
	allowed                  []string // GitLab allowed_email_domains_list: set by a group owner
	github                   string   // the GitHub handle the org links to (Hugging Face socials)
}

// scoreForgeOrg turns forge profile facts into attribution features. A name
// match alone stays a candidate (at most 3 points): only a link from the
// company, a verified or owner-set domain, or a self-declared tie to a seed
// domain or company GitHub org reaches Probable.
func scoreForgeOrg(env *engine.Env, f orgFacts) []Feature {
	cfg := env.Run.Config
	var fs []Feature
	if len(f.allowed) > 0 {
		ours := ""
		for _, d := range f.allowed {
			if cfg.IsSeedDomain(d) {
				ours = d
				break
			}
		}
		if ours != "" {
			fs = append(fs, Feature{"allowed_email_domain", ours, PtsVerifiedDomain})
		} else {
			fs = append(fs, Feature{"allowed_email_domain_other", strings.Join(f.allowed, ","), PtsVerifiedOther})
		}
	}
	for _, s := range f.sites {
		if s != "" && cfg.IsSeedDomain(names.Host(s)) {
			fs = append(fs, Feature{"profile_domain_match", s, PtsDomainMatch})
			break
		}
	}
	if h := orgKey(f.github); h != "" && companyOrgs(env, "github")[h] {
		fs = append(fs, Feature{"links_company_github_org", h, PtsLinksCompanyGitHubOrg})
	}
	if cfg.Company != "" && f.name != "" {
		if exact, partial := names.Similar(f.name, cfg.Company); exact {
			fs = append(fs, Feature{"name_exact", f.name, PtsNameExact})
		} else if partial {
			fs = append(fs, Feature{"name_partial", f.name, PtsNamePartial})
		}
	}
	login := names.Normalize(f.login)
	for _, v := range names.CompanyVariants(cfg.Company, cfg.SeedDomains()) {
		if login != "" && v.Slug && !v.Weak && login == names.Normalize(v.Value) {
			fs = append(fs, Feature{"login_exact", v.Value, PtsLoginExact})
			break
		}
	}
	desc := strings.ToLower(f.description)
	for _, d := range cfg.SeedDomains() {
		if strings.Contains(desc, d) {
			fs = append(fs, Feature{"description_mentions_domain", d, PtsNamePartial})
			break
		}
	}
	return fs
}

// nameWorthProfile reports whether a search hit resembles the company enough
// to spend requests on its full profile.
func nameWorthProfile(env *engine.Env, f orgFacts) bool {
	for _, fe := range scoreForgeOrg(env, f) {
		if fe.Points > 0 {
			return true
		}
	}
	return false
}

func writeFeatures(out *engine.Out, id int64, fs []Feature, src string) error {
	for _, f := range fs {
		if err := out.Evidence(id, f.Feature, f.Value, f.Points, src); err != nil {
			return err
		}
	}
	return nil
}

// orgAccepts is the profile collectors' rule: an org of the platform whose
// profile was never read and that is not already confirmed (a link from the
// company site needs no more requests).
func orgAccepts(e store.Entity, platform string) bool {
	return e.Kind == KOrg && e.Platform == platform && !has(e.Data, forgeProfileKey) && e.Points < engine.Confirmed
}

// listAccepts is the listing collectors' rule: probable or better and not
// known to be missing.
func listAccepts(e store.Entity, kind, platform string) bool {
	return e.Kind == kind && e.Platform == platform && e.Points >= engine.Probable && e.Data["exists"] != false
}

// ---- repo emission --------------------------------------------------------

// forgeRepo is one repo a forge listed, before it becomes an entity.
type forgeRepo struct {
	platform string
	name     string // the forge's spelling: path_with_namespace, full_name, <kind>/<id>
	data     map[string]any
	badURL   bool // the answer carried a clone or web URL that forgeURL refused
}

// emitRepos records listed repos under owner. Company repos carry the
// owner's points and are re-mirrored if they were mirrored under a weaker
// scope. Employee repos keep a stronger scope they already have.
func emitRepos(env *engine.Env, out *engine.Out, owner store.Entity, scope, src string, repos []forgeRepo) error {
	for _, r := range repos {
		key := RepoKey(r.platform, r.name)
		subject := "repo:" + r.platform + ":" + key
		if r.badURL {
			out.Gap(subject, "the forge answered with a clone or web URL off its own host or carrying credentials: ignored")
		}
		if scope == ScopeCompany {
			r.data["scope"] = ScopeCompany
		}
		id, err := out.Entity(KRepo, r.platform, key, r.name, r.data)
		if err != nil {
			return err
		}
		if scope == ScopeCompany {
			if err := out.Evidence(id, "owned_by", owner.Key, owner.Points, src); err != nil {
				return err
			}
			if err := upgradeToCompany(env, out, id); err != nil {
				return err
			}
		} else {
			if err := setScope(env, out, id, ScopeEmployee); err != nil {
				return err
			}
			if err := out.Evidence(id, "owned_by_employee_account", owner.Key, 0, src); err != nil {
				return err
			}
		}
		if err := out.Edge(owner.ID, id, "owns"); err != nil {
			return err
		}
	}
	return nil
}

// listingResult records how a repo listing ended on the owner, and returns
// err unchanged. A listing cut short is never marked complete.
func listingResult(out *engine.Out, owner store.Entity, l forge.Listing, n int, err error) error {
	complete := err == nil && !l.Truncated
	if _, uerr := out.Entity(owner.Kind, owner.Platform, owner.Key, "", map[string]any{"repos_listed": n, "listing_complete": complete}); uerr != nil {
		return errors.Join(err, uerr)
	}
	subject := owner.Kind + ":" + owner.Platform + ":" + owner.Key
	if l.Truncated {
		out.Gap(subject, fmt.Sprintf("repo listing incomplete after %d pages: %s", l.Pages, l.Reason))
	}
	if err != nil && n > 0 {
		out.Gap(subject, fmt.Sprintf("repo listing stopped after %d repos: %v", n, err))
	}
	return err
}

// ---- GitLab ---------------------------------------------------------------

// GitLabGroups finds GitLab groups for the company: a top-level group search
// per name variant, and a profile read for groups found elsewhere (homepage
// links, package metadata). It scores each group: allowed_email_domains_list
// on a seed domain is set by the group owner and counts like a verified
// domain. A name match alone stays a candidate.
type GitLabGroups struct{}

func (GitLabGroups) Name() string   { return "gitlab_groups" }
func (GitLabGroups) Source() string { return SrcGitLab }

func (GitLabGroups) Accepts(_ *engine.Env, e store.Entity) bool {
	return e.Kind == KVariant || orgAccepts(e, "gitlab")
}

func (GitLabGroups) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	c, err := gitlabClient(env)
	if err != nil {
		return err
	}
	if e.Kind == KVariant {
		return gitlabSearch(ctx, env, c, e, out)
	}
	return gitlabProfile(ctx, env, c, e, out)
}

func gitlabSearch(ctx context.Context, env *engine.Env, c *gitlab.Client, e store.Entity, out *engine.Out) error {
	subject := "variant:" + e.Key
	if !c.Authenticated() {
		if boolean(e.Data, "weak") {
			out.Gap(subject, "GitLab: weak name variant not searched without GITLAB_TOKEN (anonymous budget is 60 requests/h)")
			return nil
		}
		out.Gap(subject, "GitLab anonymous: 60 requests/h; user search, full profiles and group members skipped")
	}
	groups, l, err := c.SearchGroups(ctx, e.Key, true)
	if err != nil {
		return fmt.Errorf("gitlab group search %q: %w", e.Key, err)
	}
	if l.Truncated {
		out.Gap(subject, "GitLab group search incomplete: "+l.Reason)
	}
	for _, g := range groups {
		id, err := out.Entity(KOrg, "gitlab", orgKey(g.FullPath), g.FullPath, gitlabGroupData(g))
		if err != nil {
			return err
		}
		if err := out.Evidence(id, "search_hit", e.Key, 0, ""); err != nil {
			return err
		}
		org, err := env.Store.Entity(id)
		if err != nil {
			return err
		}
		if has(org.Data, forgeProfileKey) {
			continue // another variant already decided
		}
		if !nameWorthProfile(env, gitlabFacts(g)) {
			// Never profiled: a stranger's group should not cost requests.
			if err := markProfile(out, KOrg, "gitlab", org.Key, "row"); err != nil {
				return err
			}
			continue
		}
		// allowed_email_domains_list is only in the group detail.
		d, err := c.Group(ctx, strconv.FormatInt(g.ID, 10))
		if stopErr(ctx, err) {
			return err
		}
		if err != nil {
			// Scored from the search row and left unprofiled, so the
			// profile step reads the detail again later.
			out.Gap("org:gitlab:"+org.Key, "GitLab group detail: "+err.Error())
			if err := saveGitLabGroup(env, out, id, org.Key, g, false); err != nil {
				return err
			}
			continue
		}
		if err := saveGitLabGroup(env, out, id, org.Key, *d, true); err != nil {
			return err
		}
	}
	return nil
}

func markProfile(out *engine.Out, kind, platform, key, state string) error {
	_, err := out.Entity(kind, platform, key, "", map[string]any{forgeProfileKey: state})
	return err
}

func gitlabGroupData(g gitlab.Group) map[string]any {
	d := map[string]any{"exists": true, "gl_id": g.ID, "gl_kind": "group", "login": g.FullPath, "name": g.Name, "description": g.Description}
	if u, ok := forgeURL(g.WebURL, ForgeBases.GitLab, "/groups/"+g.FullPath); ok {
		d["web_url"] = u
	}
	return d
}

func gitlabFacts(g gitlab.Group) orgFacts {
	return orgFacts{login: g.Path, name: g.Name, description: g.Description, allowed: g.AllowedEmailDomains}
}

// saveGitLabGroup records a group's detail on the entity id (key): a path that
// GitLab answers under another spelling is still the entity that was asked.
func saveGitLabGroup(env *engine.Env, out *engine.Out, id int64, key string, g gitlab.Group, profiled bool) error {
	data := gitlabGroupData(g)
	if profiled {
		data[forgeProfileKey] = "done"
	}
	if len(g.AllowedEmailDomains) > 0 {
		data["allowed_email_domains"] = strings.Join(g.AllowedEmailDomains, ",")
	}
	if _, err := out.Entity(KOrg, "gitlab", key, "", data); err != nil {
		return err
	}
	return writeFeatures(out, id, scoreForgeOrg(env, gitlabFacts(g)), str(data, "web_url"))
}

// gitlabProfile reads a group found elsewhere. A path that is no group may be
// a user namespace (gitlab.com/<user> links look the same).
func gitlabProfile(ctx context.Context, env *engine.Env, c *gitlab.Client, e store.Entity, out *engine.Out) error {
	g, err := c.Group(ctx, apiName(e))
	if err == nil {
		return saveGitLabGroup(env, out, e.ID, e.Key, *g, true)
	}
	if !errors.Is(err, forge.ErrNotFound) {
		return err
	}
	if strings.Contains(apiName(e), "/") {
		return ownerMissing(out, e)
	}
	u, err := c.UserByUsername(ctx, apiName(e))
	if errors.Is(err, forge.ErrNotFound) {
		return ownerMissing(out, e)
	}
	if err != nil {
		return err
	}
	data := map[string]any{"exists": true, "gl_id": u.ID, "gl_kind": "user", "login": u.Username, "name": u.Name, forgeProfileKey: "done"}
	if w, ok := forgeURL(u.WebURL, ForgeBases.GitLab, "/"+u.Username); ok {
		data["web_url"] = w
	}
	_, err = out.Entity(KOrg, "gitlab", e.Key, "", data)
	return err
}

// ownerMissing marks an org or account the forge does not know.
func ownerMissing(out *engine.Out, e store.Entity) error {
	if _, err := out.Entity(e.Kind, e.Platform, e.Key, "", map[string]any{"exists": false, forgeProfileKey: "done"}); err != nil {
		return err
	}
	return out.Evidence(e.ID, "account_not_found", e.Key, -2, "")
}

// GitLabGroupProjects lists the projects of a company group, subgroups
// included and projects shared in from other namespaces left out. A user
// namespace the company links to is listed the same way.
type GitLabGroupProjects struct{}

func (GitLabGroupProjects) Name() string   { return "gitlab_group_projects" }
func (GitLabGroupProjects) Source() string { return SrcGitLab }

func (GitLabGroupProjects) Accepts(_ *engine.Env, e store.Entity) bool {
	return listAccepts(e, KOrg, "gitlab")
}

func (GitLabGroupProjects) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	c, err := gitlabClient(env)
	if err != nil {
		return err
	}
	subject := "org:gitlab:" + e.Key
	out.Gap(subject, "GitLab snippets: no listing API; group members are not collected")
	var ps []gitlab.Project
	var l forge.Listing
	if str(e.Data, "gl_kind") == "user" {
		ps, l, err = c.UserProjects(ctx, apiName(e))
	} else {
		id := apiName(e)
		if n := intOf(e.Data, "gl_id"); n > 0 {
			id = strconv.FormatInt(n, 10)
		}
		ps, l, err = c.GroupProjects(ctx, id)
		if errors.Is(err, forge.ErrNotFound) && str(e.Data, "gl_kind") == "" && !strings.Contains(apiName(e), "/") {
			ps, l, err = c.UserProjects(ctx, apiName(e))
		}
	}
	if errors.Is(err, forge.ErrNotFound) {
		return ownerMissing(out, e)
	}
	if eerr := emitRepos(env, out, e, ScopeCompany, "", gitlabRepos(ps)); eerr != nil {
		return eerr
	}
	return listingResult(out, e, l, len(ps), err)
}

// GitLabUserProjects lists the personal projects of an employee's GitLab
// account (probable or better).
type GitLabUserProjects struct{}

func (GitLabUserProjects) Name() string   { return "gitlab_user_projects" }
func (GitLabUserProjects) Source() string { return SrcGitLab }

func (GitLabUserProjects) Accepts(_ *engine.Env, e store.Entity) bool {
	return listAccepts(e, KAccount, "gitlab")
}

func (GitLabUserProjects) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	c, err := gitlabClient(env)
	if err != nil {
		return err
	}
	ps, l, err := c.UserProjects(ctx, apiName(e))
	if errors.Is(err, forge.ErrNotFound) {
		_, err := out.Entity(KAccount, "gitlab", e.Key, "", map[string]any{"exists": false})
		return err
	}
	if eerr := emitRepos(env, out, e, ScopeEmployee, "", gitlabRepos(ps)); eerr != nil {
		return eerr
	}
	return listingResult(out, e, l, len(ps), err)
}

func gitlabRepos(ps []gitlab.Project) []forgeRepo {
	out := make([]forgeRepo, 0, len(ps))
	for _, p := range ps {
		out = append(out, gitlabRepo(p))
	}
	return out
}

// gitlabRepo maps a project. The fork parent is only known from GET
// /projects/:id, so list answers leave fork_known unset and the mirror hook
// asks. GitLab gives no size to anonymous callers.
func gitlabRepo(p gitlab.Project) forgeRepo {
	d := map[string]any{"gl_id": p.ID, "default_branch": p.DefaultBranch, "description": p.Description,
		"created_at": p.CreatedAt, "pushed_at": p.LastActivityAt, "visibility": p.Visibility}
	if p.Visibility != "" && p.Visibility != "public" {
		// Listed only because GITLAB_TOKEN can see it: never cloned.
		d["private"] = true
	}
	if p.Archived != nil {
		d["archived"] = *p.Archived
	}
	if p.EmptyRepo != nil {
		d["empty"] = *p.EmptyRepo
	}
	if p.RepositoryAccess != "" {
		d["repository_access"] = p.RepositoryAccess
	}
	if p.WikiAccess != "" {
		d["has_wiki"] = p.WikiAccess == "enabled"
	} else if p.WikiEnabled != nil {
		d["has_wiki"] = *p.WikiEnabled
	}
	if p.ForkKnown {
		d[forkKnownKey], d["fork"] = true, p.ForkedFrom != nil
		if p.ForkedFrom != nil {
			d["parent"] = p.ForkedFrom.PathWithNamespace
		}
	}
	r := forgeRepo{platform: "gitlab", name: p.PathWithNamespace, data: d}
	r.badURL = setURLs(d, ForgeBases.GitLab, p.HTTPURLToRepo, p.WebURL, "/"+p.PathWithNamespace)
	return r
}

// setURLs stores the checked clone and web URLs and reports whether the
// answer carried one that was refused. A refused clone URL leaves clone_url
// unset, so cloneURL falls back to the platform template.
func setURLs(d map[string]any, webBase, clone, web, path string) (bad bool) {
	if u, ok := forgeURL(clone, webBase, path+".git"); ok {
		d["clone_url"] = u
	} else if clone != "" {
		bad = true
	}
	if u, ok := forgeURL(web, webBase, path); ok {
		d["web_url"] = u
	} else if web != "" {
		bad = true
	}
	return bad
}

// ---- Codeberg -------------------------------------------------------------

// CodebergOrgs probes /orgs/<name> for each slug variant (Codeberg load-sheds
// search, forges SPEC 0.8) and reads orgs found elsewhere. A website or email
// on a seed domain is the company tie.
type CodebergOrgs struct{}

func (CodebergOrgs) Name() string   { return "codeberg_orgs" }
func (CodebergOrgs) Source() string { return SrcCodeberg }

func (CodebergOrgs) Accepts(_ *engine.Env, e store.Entity) bool {
	return (e.Kind == KVariant && boolean(e.Data, "slug")) || orgAccepts(e, "codeberg")
}

func (CodebergOrgs) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	c, err := codebergClient(env)
	if err != nil {
		return err
	}
	name := apiName(e)
	if e.Kind == KVariant {
		name = strings.ReplaceAll(e.Key, " ", "")
	}
	o, err := c.Org(ctx, name)
	switch {
	case errors.Is(err, forge.ErrNotFound) && e.Kind == KVariant:
		return nil
	case errors.Is(err, forge.ErrNotFound):
		return codebergUserOwner(ctx, c, e, out)
	case err != nil:
		return err
	}
	id := e.ID
	if e.Kind == KVariant {
		if id, err = out.Entity(KOrg, "codeberg", orgKey(o.Login()), o.Login(), nil); err != nil {
			return err
		}
		if err := out.Evidence(id, "direct_login_probe", e.Key, 0, ""); err != nil {
			return err
		}
	}
	data := map[string]any{"exists": true, "cb_kind": "org", "login": o.Login(), "name": o.FullName,
		"description": o.Description, "website": o.Website, forgeProfileKey: "done"}
	key := e.Key // the entity asked about, even if the forge spells it otherwise
	if e.Kind == KVariant {
		key = orgKey(o.Login())
	}
	if _, err := out.Entity(KOrg, "codeberg", key, "", data); err != nil {
		return err
	}
	f := orgFacts{login: o.Login(), name: o.FullName, description: o.Description, sites: []string{o.Website, o.Email}}
	return writeFeatures(out, id, scoreForgeOrg(env, f), "")
}

// codebergUserOwner handles a codeberg.org/<x> link that is not an org: a
// user the company links to, whose repos are listed like an org's.
func codebergUserOwner(ctx context.Context, c *gitea.Client, e store.Entity, out *engine.Out) error {
	u, err := c.User(ctx, apiName(e))
	if errors.Is(err, forge.ErrNotFound) {
		return ownerMissing(out, e)
	}
	if err != nil {
		return err
	}
	_, err = out.Entity(KOrg, "codeberg", e.Key, "", map[string]any{"exists": true, "cb_kind": "user", "login": u.Name(),
		"name": u.FullName, forgeProfileKey: "done"})
	return err
}

// CodebergRepos lists the repos of a company org (and its public members) or
// of an employee's account.
type CodebergRepos struct{}

func (CodebergRepos) Name() string   { return "codeberg_repos" }
func (CodebergRepos) Source() string { return SrcCodeberg }

func (CodebergRepos) Accepts(_ *engine.Env, e store.Entity) bool {
	return listAccepts(e, KOrg, "codeberg") || listAccepts(e, KAccount, "codeberg")
}

func (CodebergRepos) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	c, err := codebergClient(env)
	if err != nil {
		return err
	}
	scope := ScopeCompany
	if e.Kind == KAccount {
		scope = ScopeEmployee
	}
	rs, l, err := c.UserRepos(ctx, apiName(e)) // works for orgs and users
	if errors.Is(err, forge.ErrNotFound) {
		_, err := out.Entity(e.Kind, e.Platform, e.Key, "", map[string]any{"exists": false})
		return err
	}
	repos := make([]forgeRepo, 0, len(rs))
	for _, r := range rs {
		repos = append(repos, codebergRepo(r))
	}
	if eerr := emitRepos(env, out, e, scope, "", repos); eerr != nil {
		return eerr
	}
	if err := listingResult(out, e, l, len(rs), err); err != nil {
		return err
	}
	if e.Kind != KOrg || str(e.Data, "cb_kind") == "user" {
		return nil
	}
	return codebergMembers(ctx, c, e, out)
}

func codebergMembers(ctx context.Context, c *gitea.Client, e store.Entity, out *engine.Out) error {
	ms, l, err := c.OrgPublicMembers(ctx, apiName(e))
	if stopErr(ctx, err) {
		return err
	}
	if err != nil && !errors.Is(err, forge.ErrNotFound) {
		out.Gap("org:codeberg:"+e.Key, "public members: "+err.Error())
	}
	if l.Truncated {
		out.Gap("org:codeberg:"+e.Key, "public member listing incomplete: "+l.Reason)
	}
	for _, m := range ms {
		if err := memberAccount(out, e, "codeberg", m.Name(), m.FullName); err != nil {
			return err
		}
	}
	return nil
}

// memberAccount records a public member of a company org, as GitHub public
// members are.
func memberAccount(out *engine.Out, org store.Entity, platform, login, name string) error {
	id, err := out.Entity(KAccount, platform, orgKey(login), login, map[string]any{"login": login, "name": name})
	if err != nil {
		return err
	}
	if err := out.Evidence(id, "public_member_of_org", org.Key, PtsOrgMember, ""); err != nil {
		return err
	}
	return out.Edge(id, org.ID, "member_of")
}

// codebergRepo maps a repo. List answers carry fork, parent and size, so the
// mirror hook needs no request.
func codebergRepo(r gitea.Repo) forgeRepo {
	d := map[string]any{"cb_id": r.ID, "size_kb": float64(r.SizeKiB), "fork": r.Fork, forkKnownKey: true,
		"default_branch": r.DefaultBranch, "empty": r.Empty, "archived": r.Archived, "private": r.Private || r.Internal,
		"description": r.Description, "created_at": r.CreatedAt, "pushed_at": r.UpdatedAt, "pull_mirror": r.Mirror}
	if r.Parent != nil {
		d["parent"] = r.Parent.FullName
	}
	if r.HasWikiContents != nil {
		d["has_wiki"] = *r.HasWikiContents
	} else {
		d["has_wiki"] = r.HasWiki
	}
	if r.OriginalURL != "" {
		// A migration source can hold the token it was pulled with, in the
		// userinfo or the query.
		d["original_url"] = fetch.RedactURL(r.OriginalURL)
	}
	fr := forgeRepo{platform: "codeberg", name: r.FullName, data: d}
	fr.badURL = setURLs(d, ForgeBases.Codeberg, r.CloneURL, r.HTMLURL, "/"+r.FullName)
	return fr
}

// ---- Bitbucket ------------------------------------------------------------

// BitbucketWorkspaces probes workspace slugs from the name variants (there is
// no search). A workspace shows no website or domain, so a probe alone only
// makes a candidate: a link from the company site is what confirms one.
type BitbucketWorkspaces struct{}

func (BitbucketWorkspaces) Name() string   { return "bitbucket_workspaces" }
func (BitbucketWorkspaces) Source() string { return SrcBitbucket }

func (BitbucketWorkspaces) Accepts(_ *engine.Env, e store.Entity) bool {
	// Weak variants are not worth one of the 60 anonymous requests an hour.
	return (e.Kind == KVariant && boolean(e.Data, "slug") && !boolean(e.Data, "weak")) || orgAccepts(e, "bitbucket")
}

func (BitbucketWorkspaces) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	c, err := bitbucketClient(env)
	if err != nil {
		return err
	}
	slug := apiName(e)
	if e.Kind == KVariant {
		slug = strings.ToLower(strings.ReplaceAll(e.Key, " ", ""))
	}
	w, err := c.Workspace(ctx, slug)
	switch {
	case errors.Is(err, forge.ErrNotFound) && e.Kind == KVariant:
		out.Gap("variant:"+e.Key, "Bitbucket has no workspace search: only the slug "+slug+" was probed, and it does not exist")
		return nil
	case errors.Is(err, forge.ErrNotFound):
		return ownerMissing(out, e)
	case err != nil:
		return err
	}
	id, err := out.Entity(KOrg, "bitbucket", orgKey(w.Slug), w.Slug, map[string]any{"exists": true, "login": w.Slug,
		"name": w.Name, forgeProfileKey: "done"})
	if err != nil {
		return err
	}
	if e.Kind == KVariant {
		if err := out.Evidence(id, "direct_login_probe", e.Key, 0, ""); err != nil {
			return err
		}
	}
	return writeFeatures(out, id, scoreForgeOrg(env, orgFacts{login: w.Slug, name: w.Name}), "")
}

// BitbucketRepos lists the repos of a company workspace. is_private on a
// workspace is about its listing, not its repos, so it is never a reason to skip.
type BitbucketRepos struct{}

func (BitbucketRepos) Name() string   { return "bitbucket_repos" }
func (BitbucketRepos) Source() string { return SrcBitbucket }

func (BitbucketRepos) Accepts(_ *engine.Env, e store.Entity) bool {
	return listAccepts(e, KOrg, "bitbucket")
}

func (BitbucketRepos) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	c, err := bitbucketClient(env)
	if err != nil {
		return err
	}
	rs, l, err := c.WorkspaceRepos(ctx, apiName(e))
	if errors.Is(err, forge.ErrNotFound) {
		return ownerMissing(out, e)
	}
	repos := make([]forgeRepo, 0, len(rs))
	for _, r := range rs {
		repos = append(repos, bitbucketRepo(r))
	}
	if eerr := emitRepos(env, out, e, ScopeCompany, "", repos); eerr != nil {
		return eerr
	}
	return listingResult(out, e, l, len(rs), err)
}

func bitbucketRepo(r bitbucket.Repo) forgeRepo {
	d := map[string]any{"size_kb": float64(r.SizeBytes) / 1024, "fork": r.Parent != nil, forkKnownKey: true,
		"default_branch": r.DefaultBranch(), "empty": r.MainBranch == nil, "has_wiki": r.HasWiki, "private": r.IsPrivate,
		"scm": r.SCM, "description": r.Description, "created_at": r.CreatedOn, "pushed_at": r.UpdatedOn}
	if p := r.ParentName(); p != "" {
		d["parent"] = p
	}
	fr := forgeRepo{platform: "bitbucket", name: r.FullName, data: d}
	fr.badURL = setURLs(d, ForgeBases.Bitbucket, r.CloneHTTPS(), r.Links.HTML.Href, "/"+r.FullName)
	return fr
}

// ---- Hugging Face ---------------------------------------------------------

var hfKinds = []hf.Kind{hf.Models, hf.Datasets, hf.Spaces}

// HFOrgs finds Hugging Face orgs: quicksearch per name variant, then the
// overview and socials of hits that resemble the company, and of orgs found
// elsewhere. socials.github naming a company GitHub org is the company tie.
type HFOrgs struct{}

func (HFOrgs) Name() string   { return "hf_orgs" }
func (HFOrgs) Source() string { return SrcHuggingFace }

func (HFOrgs) Accepts(_ *engine.Env, e store.Entity) bool {
	return e.Kind == KVariant || orgAccepts(e, "huggingface")
}

func (HFOrgs) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	c, err := hfClient(env)
	if err != nil {
		return err
	}
	if e.Kind != KVariant {
		return hfProfile(ctx, env, c, e.ID, e, apiName(e), out)
	}
	hits, err := c.SearchOrgs(ctx, e.Key, 20)
	if err != nil {
		return fmt.Errorf("hf org search %q: %w", e.Key, err)
	}
	for _, h := range hits {
		id, err := out.Entity(KOrg, "huggingface", orgKey(h.Name), h.Name, map[string]any{"login": h.Name, "name": h.Fullname})
		if err != nil {
			return err
		}
		if err := out.Evidence(id, "search_hit", e.Key, 0, ""); err != nil {
			return err
		}
		org, err := env.Store.Entity(id)
		if err != nil {
			return err
		}
		if has(org.Data, forgeProfileKey) {
			continue // another variant already decided
		}
		if !nameWorthProfile(env, orgFacts{login: h.Name, name: h.Fullname}) {
			if err := markProfile(out, KOrg, "huggingface", org.Key, "row"); err != nil {
				return err
			}
			continue
		}
		if err := hfProfile(ctx, env, c, id, org, h.Name, out); err != nil {
			return err
		}
	}
	return nil
}

// hfProfile reads an org's overview and socials. A name that is no org may be
// a user the company links to.
func hfProfile(ctx context.Context, env *engine.Env, c *hf.Client, id int64, e store.Entity, name string, out *engine.Out) error {
	o, err := c.OrgOverview(ctx, name)
	if errors.Is(err, forge.ErrNotFound) {
		u, uerr := c.UserOverview(ctx, name)
		if errors.Is(uerr, forge.ErrNotFound) {
			return ownerMissing(out, e)
		}
		if uerr != nil {
			return uerr
		}
		_, err := out.Entity(KOrg, "huggingface", e.Key, "", map[string]any{"exists": true, "hf_kind": "user",
			"login": u.User, "name": u.Fullname, forgeProfileKey: "done"})
		return err
	}
	if err != nil {
		return err
	}
	f := orgFacts{login: o.Name, name: o.Fullname, description: o.Details}
	soc, err := c.OrgSocials(ctx, o.Name)
	switch {
	case stopErr(ctx, err):
		return err
	case err != nil:
		out.Gap("org:huggingface:"+e.Key, "socials: "+err.Error())
	default:
		f.github = soc.Handles["github"]
	}
	data := map[string]any{"exists": true, "hf_kind": "org", "login": o.Name, "name": o.Fullname, "description": o.Details,
		"hf_verified": o.IsVerified, forgeProfileKey: "done"}
	if f.github != "" {
		data["github"] = f.github
	}
	if _, err := out.Entity(KOrg, "huggingface", e.Key, "", data); err != nil {
		return err
	}
	return writeFeatures(out, id, scoreForgeOrg(env, f), "")
}

// HFOrgRepos lists the models, datasets and spaces of a company org, and its
// members (the people pivot).
type HFOrgRepos struct{}

func (HFOrgRepos) Name() string   { return "hf_org_repos" }
func (HFOrgRepos) Source() string { return SrcHuggingFace }

func (HFOrgRepos) Accepts(_ *engine.Env, e store.Entity) bool {
	return listAccepts(e, KOrg, "huggingface")
}

func (HFOrgRepos) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	c, err := hfClient(env)
	if err != nil {
		return err
	}
	if err := hfListRepos(ctx, env, c, e, ScopeCompany, out); err != nil {
		return err
	}
	if str(e.Data, "hf_kind") == "user" {
		return nil
	}
	ms, l, err := c.OrgMembers(ctx, apiName(e))
	switch {
	case stopErr(ctx, err):
		return err
	case errors.Is(err, forge.ErrAuth):
		out.Gap("org:huggingface:"+e.Key, "member list is not public")
	case errors.Is(err, forge.ErrNotFound):
		// A user namespace the company links to has no member list.
	case err != nil:
		out.Gap("org:huggingface:"+e.Key, "members: "+err.Error())
	}
	if l.Truncated {
		out.Gap("org:huggingface:"+e.Key, "member listing incomplete: "+l.Reason)
	}
	for _, m := range ms {
		if err := memberAccount(out, e, "huggingface", m.User, m.Fullname); err != nil {
			return err
		}
	}
	return nil
}

// HFUserRepos lists the models, datasets and spaces of an employee's Hugging
// Face account (probable or better).
type HFUserRepos struct{}

func (HFUserRepos) Name() string   { return "hf_user_repos" }
func (HFUserRepos) Source() string { return SrcHuggingFace }

func (HFUserRepos) Accepts(_ *engine.Env, e store.Entity) bool {
	return listAccepts(e, KAccount, "huggingface")
}

func (HFUserRepos) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	c, err := hfClient(env)
	if err != nil {
		return err
	}
	return hfListRepos(ctx, env, c, e, ScopeEmployee, out)
}

// hfListRepos lists the three repo types of an author. All three are tried
// before an error is returned, and the owner is marked complete only when
// every listing was.
func hfListRepos(ctx context.Context, env *engine.Env, c *hf.Client, e store.Entity, scope string, out *engine.Out) error {
	var all forge.Listing
	n := 0
	var errs []error
	for _, k := range hfKinds {
		rs, l, err := c.Repos(ctx, k, apiName(e))
		repos := make([]forgeRepo, 0, len(rs))
		for _, r := range rs {
			repos = append(repos, hfRepo(r))
		}
		if eerr := emitRepos(env, out, e, scope, "", repos); eerr != nil {
			return eerr
		}
		n += len(rs)
		all.Pages += l.Pages
		if l.Truncated {
			all.Truncated = true
			all.Reason = strings.TrimPrefix(all.Reason+"; "+string(k)+": "+l.Reason, "; ")
		}
		if err != nil {
			errs = append(errs, err)
			if stopErr(ctx, err) {
				break
			}
		}
	}
	return listingResult(out, e, all, n, errors.Join(errs...))
}

// hfRepo maps a model, dataset or space. The key is <kind>/<id> lower case.
// The clone URL keeps the Hub's spelling of the id, and is also the web page.
func hfRepo(r hf.Repo) forgeRepo {
	name := r.Key()
	d := map[string]any{"hf_id": r.ID, "hf_kind": string(r.Kind), "private": r.Private, "gated": string(r.Gated),
		"disabled": r.Disabled, "sha": r.SHA, "created_at": r.CreatedAt, "pushed_at": r.LastModified,
		"fork": false, forkKnownKey: true}
	if r.SDK != "" {
		d["sdk"] = r.SDK
	}
	if t, ok := PlatformTraits("huggingface"); ok && t.CloneURL != nil {
		u := t.CloneURL(name)
		d["clone_url"], d["web_url"] = u, u
	}
	return forgeRepo{platform: "huggingface", name: name, data: d}
}

// ---- mirror hooks (platformHooks in mirror.go) ----------------------------

// forgeView reads a repo field from the hook's fresh data first, then from
// the stored entity.
type forgeView struct {
	data map[string]any
	e    store.Entity
}

func (v forgeView) get(k string) any {
	if x, ok := v.data[k]; ok {
		return x
	}
	return v.e.Data[k]
}
func (v forgeView) str(k string) string { s, _ := v.get(k).(string); return s }
func (v forgeView) is(k string) bool    { b, _ := v.get(k).(bool); return b }

// skipMirror records a skip decided before any fetch.
func skipMirror(out *engine.Out, e store.Entity, data map[string]any, reason string, gap bool) (bool, error) {
	data["mirror"], data["skip_reason"] = "skipped", reason
	if gap {
		out.Gap("repo:"+e.Platform+":"+e.Key, "not mirrored: "+reason)
	}
	return true, nil
}

// missingRepo marks a repo the forge API no longer shows anonymously.
func missingRepo(out *engine.Out, e store.Entity, data map[string]any, why string) (bool, error) {
	data["exists"] = false
	return skipMirror(out, e, data, why, true)
}

// forgeDecide applies the rules every forge shares once the metadata is in:
// private, empty, oversized, and forks of another owner's repo are not
// mirrored. Without a measured ahead count (GitHub's compare call), a fork is
// never mirrored as the fork owner's code.
func forgeDecide(out *engine.Out, e store.Entity, data map[string]any, owner func(string) string) (bool, error) {
	// CodeMirror reads the wiki flag and the HEAD fallback from data only. A
	// hook that made no request (the listing already told) carries them over.
	for _, k := range []string{"has_wiki", "default_branch"} {
		if _, ok := data[k]; !ok && has(e.Data, k) {
			data[k] = e.Data[k]
		}
	}
	v := forgeView{data, e}
	switch {
	case v.is("private"):
		// The brief asks for a gap: the repo exists but is not scanned.
		return skipMirror(out, e, data, "private repository (visible only to the scanning token)", true)
	case v.is("empty"):
		return skipMirror(out, e, data, "empty repository", false)
	case v.is("fork") && v.str("parent") == "":
		return skipMirror(out, e, data, "fork of an unknown parent: the fork's own commits cannot be told apart", true)
	case v.is("fork") && owner(v.str("parent")) != owner(e.Key):
		return skipMirror(out, e, data, "fork of "+v.str("parent")+" (another owner): not mirrored as this owner's code", true)
	}
	if kb := knownSizeKB(data, e); kb > maxRepoKB() {
		return skipMirror(out, e, data, fmt.Sprintf("%.0f MB is over MUNCHER_MAX_REPO_MB", kb/1024), true)
	}
	return false, nil
}

func ownerOf(full string) string { o, _, _ := strings.Cut(strings.ToLower(full), "/"); return o }

// servedBy reports whether the repo is cloned from the forge at base. Only
// then does that forge's API know the repo: a clone URL elsewhere (a local
// fixture, a mirror on another host) is mirrored on its stored data alone.
func servedBy(e store.Entity, base string) bool {
	u, err := url.Parse(cloneURL(e))
	b, berr := url.Parse(base)
	return err == nil && berr == nil && strings.EqualFold(u.Scheme, b.Scheme) && strings.EqualFold(u.Host, b.Host)
}

// gitlabMeta confirms the project through the API before any git request
// (an anonymous git refusal counts towards GitLab's 15-minute IP ban) and
// reads the fork parent, which list answers omit.
func gitlabMeta(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out, data map[string]any) (bool, error) {
	if err := sourceOff(env, SrcGitLab); err != nil {
		return false, err
	}
	if !boolean(e.Data, forkKnownKey) && servedBy(e, ForgeBases.GitLab) {
		c, err := gitlabClient(env)
		if err != nil {
			return false, err
		}
		id := forgeName(e)
		if n := intOf(e.Data, "gl_id"); n > 0 {
			id = strconv.FormatInt(n, 10)
		}
		p, err := c.Project(ctx, id)
		switch {
		case errors.Is(err, forge.ErrNotFound), errors.Is(err, forge.ErrAuth):
			return missingRepo(out, e, data, "GitLab API: project not found or not public")
		case err != nil:
			return false, err
		}
		r := gitlabRepo(*p)
		if r.badURL {
			out.Gap("repo:gitlab:"+e.Key, "the forge answered with a clone or web URL off its own host or carrying credentials: ignored")
		}
		for k, val := range r.data {
			data[k] = val
		}
	}
	if a := (forgeView{data, e}).str("repository_access"); a != "" && a != "enabled" {
		return skipMirror(out, e, data, "repository access level is "+a+": anonymous git is refused", true)
	}
	return forgeDecide(out, e, data, topSegment)
}

// codebergMeta reads the repo when no listing did (a repo found some other
// way). List answers already carry fork, parent and size.
func codebergMeta(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out, data map[string]any) (bool, error) {
	if err := sourceOff(env, SrcCodeberg); err != nil {
		return false, err
	}
	if !boolean(e.Data, forkKnownKey) && servedBy(e, ForgeBases.Codeberg) {
		c, err := codebergClient(env)
		if err != nil {
			return false, err
		}
		p, err := forge.Segments(forgeName(e), 2)
		if err != nil {
			return skipMirror(out, e, data, "repo name cannot be put in an API path", true)
		}
		var r gitea.Repo
		err = c.GetJSON(ctx, c.URL("/api/v1/repos/"+p, nil), &r)
		switch {
		case errors.Is(err, forge.ErrNotFound), errors.Is(err, forge.ErrAuth):
			return missingRepo(out, e, data, "Codeberg API: repository not found or not public")
		case err != nil:
			return false, err
		}
		fr := codebergRepo(r)
		for k, val := range fr.data {
			data[k] = val
		}
	}
	return forgeDecide(out, e, data, ownerOf)
}

// bitbucketMeta reads the repo when no listing did.
func bitbucketMeta(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out, data map[string]any) (bool, error) {
	if err := sourceOff(env, SrcBitbucket); err != nil {
		return false, err
	}
	if !boolean(e.Data, forkKnownKey) && servedBy(e, ForgeBases.Bitbucket) {
		c, err := bitbucketClient(env)
		if err != nil {
			return false, err
		}
		ws, slug, _ := strings.Cut(forgeName(e), "/")
		r, err := c.Repo(ctx, ws, slug)
		switch {
		case errors.Is(err, forge.ErrNotFound), errors.Is(err, forge.ErrAuth):
			return missingRepo(out, e, data, "Bitbucket API: repository not found or not public")
		case errors.Is(err, forge.ErrBadName):
			return skipMirror(out, e, data, "repo name cannot be put in an API path", true)
		case err != nil:
			return false, err
		}
		fr := bitbucketRepo(*r)
		for k, val := range fr.data {
			data[k] = val
		}
	}
	if scm := (forgeView{data, e}).str("scm"); scm != "" && scm != "git" {
		return skipMirror(out, e, data, "not a git repository (scm "+scm+")", true)
	}
	return forgeDecide(out, e, data, ownerOf)
}

// hfMeta always asks the Hub: gated repos answer 401 over git, the same as a
// missing one, and git would then call them deleted. Their metadata is still
// readable, so the gate is seen here and recorded as a gap. LFS content is
// never fetched: a bare mirror holds only the pointer files.
func hfMeta(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out, data map[string]any) (bool, error) {
	if err := sourceOff(env, SrcHuggingFace); err != nil {
		return false, err
	}
	if !servedBy(e, ForgeBases.HuggingFace) {
		return forgeDecide(out, e, data, func(s string) string { return s })
	}
	c, err := hfClient(env)
	if err != nil {
		return false, err
	}
	kind, id, _ := strings.Cut(forgeName(e), "/")
	if s := str(e.Data, "hf_id"); s != "" {
		id = s
	}
	r, err := c.Repo(ctx, hf.Kind(kind), id)
	switch {
	case errors.Is(err, forge.ErrNotFound):
		return missingRepo(out, e, data, "Hugging Face: repository not found or private (the Hub answers 401 for both)")
	case errors.Is(err, forge.ErrGated):
		return skipMirror(out, e, data, "gated repository: content needs an accepted access request, and muncher clones anonymously", true)
	case errors.Is(err, forge.ErrBadName):
		return skipMirror(out, e, data, "repo id cannot be put in an API path", true)
	case err != nil:
		return false, err
	}
	data["gated"], data["private"], data["disabled"], data["sha"] = string(r.Gated), r.Private, r.Disabled, r.SHA
	data["files"], data["lfs"] = len(r.Siblings), "pointers only (LFS content is never fetched)"
	switch {
	case r.NeedsAccess():
		return skipMirror(out, e, data, "gated repository ("+string(r.Gated)+"): content needs an accepted access request, and muncher clones anonymously", true)
	case r.Disabled:
		return skipMirror(out, e, data, "disabled by the Hub", true)
	case r.Siblings != nil && len(r.Siblings) == 0:
		// Only an empty siblings array counts: a missing key is not proof.
		data["empty"] = true
	}
	return forgeDecide(out, e, data, func(s string) string { return s })
}
