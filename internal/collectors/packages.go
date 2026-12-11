package collectors

// Package registries (npm, PyPI): which published packages are the company's,
// and who publishes them.
//
// Names come from three places: the manifests at HEAD of mirrored company and
// employee repos, the package lists of npm scopes tied to the company, and the
// package lists of registry accounts tied to the company. A name is only ever
// a candidate. A package is collected (a repo entity with data.artifact) only
// when the registry ties it to the company or an employee (packages SPEC 5.3):
//   - it lives under an npm scope or PyPI organization tied to the company;
//   - its repository link names a company or employee repo whose own
//     manifest names the package (so a squatter who points at a company repo
//     gains nothing unless that repo really publishes this name);
//   - its current maintainers are company people: a registry-verified account
//     address on a seed domain, or a registry account already tied to the
//     company.
// Everything else is a lead: a gap in the report and an entry in the source's
// data.package_leads, never a collected package. Addresses the package
// metadata merely lists (npm author, PyPI author_email) are self-declared and
// can be spoofed, so they never attribute a package on their own.
//
// Nothing is downloaded here. A collected package carries the versions chosen
// for artifact_mirror: data.versions, oldest first, each with its files (URL,
// file name, digest, declared size), all checked against the registry's own
// file hosts. No request ever goes to a private registry named in .npmrc or
// publishConfig: such a host is a lead only.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/manifest"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/registry"
	"github.com/panterasbook29/secretMuncher/internal/registry/npm"
	"github.com/panterasbook29/secretMuncher/internal/registry/pypi"
	"github.com/panterasbook29/secretMuncher/internal/store"
	"github.com/panterasbook29/secretMuncher/internal/weblink"
)

// Sources of the package collectors (--disable npm, --disable pypi).
const (
	SrcNPM  = "npm"
	SrcPyPI = "pypi"
)

// RegistryBases are the registry API roots. Tests point them at httptest.
// A registry's own host is always an allowed artifact host, so a test
// registry can serve its own tarballs.
var RegistryBases = struct{ NPM, PyPI string }{npm.DefaultBase, pypi.DefaultBase}

// Budgets and caps.
const (
	registryBudgetKey = "registry_requests"
	registryBudgetVar = "MUNCHER_REGISTRY_REQUESTS"
	registryBudgetDef = 1000
	pkgVersionsVar    = "MUNCHER_PKG_VERSIONS"
	pkgVersionsDef    = 10

	maxPkgNamesPerRepo  = 200  // public names looked up per repo
	maxScopePackages    = 200  // packages looked up per company scope
	maxAccountPackages  = 50   // packages looked up per employee account
	maxScopeProbe       = 10   // packages of an untied scope checked for a tie
	maxManifestFiles    = 1000 // manifests read per repo
	maxPkgLeadsRecorded = 100  // package_leads entries kept per source
)

// Points (REVIEW.md C11). Package metadata that the registry verified (an
// npm account address) counts like a commit address. Metadata the uploader
// typed (npm author, PyPI author_email) counts like a manifest.
const (
	ptsPkgVerifiedEmail = 8 // registry account address on a seed domain
	ptsPkgListedAddress = 5 // self-declared address on a seed domain (manifest_lists_company_address)
	ptsPkgCompanyRole   = 5 // maintains a package of a company scope or organization
	ptsPkgLinkScopeRole = 2 // the same, when only repository links tie the scope
	ptsScopeTiedPeople  = 8 // a scope package is maintained by company people
	ptsScopeTiedLink    = 5 // a scope package links a company repo that names it
	mPkgWorkEmail       = 8 // registry account address == the person's work address
	mPkgPersonalAddress = 6 // registry account address == an address already tied to the person
	mPkgMetadataEmail   = 4 // PyPI metadata address == work address, one role user
)

// Lead codes, kept in the source's data.package_leads, and the gap text of each.
const (
	leadNameOnly     = "name_only"
	leadNotPublic    = "not_public"
	leadUnpublished  = "unpublished"
	leadCoMaintained = "co_maintained"
	leadSelfDeclared = "self_declared_only"
	leadInternalFree = "internal_unclaimed"
	leadInternalUsed = "internal_claimed"
)

var leadText = map[string]string{
	leadNameOnly:     "lead only, not collected: nothing ties it to the company (no company maintainer, no link to a company repo that names it)",
	leadNotPublic:    "lead only: named in a company manifest but not on the public registry (never published, removed, or private)",
	leadUnpublished:  "lead only: unpublished from the registry, nothing to collect",
	leadCoMaintained: "lead only: an employee co-maintains this third-party package but published no version with a company address",
	leadSelfDeclared: "lead only: only the self-declared author or maintainer address is on a company domain, which anyone can write",
	leadInternalFree: "lead: internal name (publishes to a private registry) is unclaimed on the public registry, a dependency-confusion risk. Do not register it",
	leadInternalUsed: "lead: internal name (publishes to a private registry) also exists on the public registry. Check whether that package is the company's",
}

// PackageLeadText is the report wording of a data.package_leads code, "" for
// an unknown one.
func PackageLeadText(code string) string { return leadText[code] }

// privateRegistryLead is the gap text for a private registry or index host.
const privateRegistryLead = "private registry lead (from a company manifest): never contacted"

// registryBudgets holds one request budget per store, as fetch.Budget wants
// (two budgets on one key can refuse a take that would fit).
var registryBudgets sync.Map

// registryBudget is the run's MUNCHER_REGISTRY_REQUESTS budget, shared by
// every npm and PyPI request of the run directory, downloads included.
func registryBudget(env *engine.Env) *fetch.Budget {
	if b, ok := registryBudgets.Load(env.Store); ok {
		return b.(*fetch.Budget)
	}
	nb := fetch.NewBudget(env.Store, registryBudgetKey, int64(envInt(registryBudgetVar, registryBudgetDef)), registryBudgetVar)
	b, _ := registryBudgets.LoadOrStore(env.Store, nb)
	return b.(*fetch.Budget)
}

// budgetedHTTP spends one request of the registry budget per call.
type budgetedHTTP struct {
	c *fetch.Client
	b *fetch.Budget
}

func (h budgetedHTTP) Get(ctx context.Context, url string, headers map[string]string) (*fetch.Response, error) {
	if err := h.b.Take(1); err != nil {
		return nil, err
	}
	return h.c.Get(ctx, url, headers)
}

func (h budgetedHTTP) Post(ctx context.Context, url string, headers map[string]string, body []byte) (*fetch.Response, error) {
	if err := h.b.Take(1); err != nil {
		return nil, err
	}
	return registry.FetchPoster{C: h.c}.Post(ctx, url, headers, body)
}

func npmClient(env *engine.Env) *npm.Client {
	c := npm.New(budgetedHTTP{env.HTTP, registryBudget(env)})
	c.Base = RegistryBases.NPM
	return c
}

func pypiClient(env *engine.Env) *pypi.Client {
	h := budgetedHTTP{env.HTTP, registryBudget(env)}
	c := pypi.New(h, h)
	c.Base = RegistryBases.PyPI
	return c
}

// fatalPkgErr is an error that ends the job: a spent budget, a guard refusal,
// the registry asking us to slow down, or the run ending. Anything else is
// one package's problem and becomes a gap.
func fatalPkgErr(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, fetch.ErrBudgetExhausted) || errors.Is(err, fetch.ErrGuard) ||
		errors.Is(err, registry.ErrRateLimited)
}

// Registry web pages, built by internal/weblink. A name that cannot be
// escaped safely gives "", so no link is stored for it.
func npmPage(name string) string      { return repoPage("npm", name) }
func pypiPage(norm string) string     { return repoPage("pypi", norm) }
func npmUserPage(user string) string  { u, _ := weblink.Account("npm", user, nil); return u }
func pypiUserPage(user string) string { u, _ := weblink.Account("pypi", user, nil); return u }
func npmOrgPage(scope string) string  { u, _ := weblink.Org("npm", scope); return u }
func pypiOrgPage(org string) string   { u, _ := weblink.Org("pypi", org); return u }

func repoPage(platform, key string) string {
	u, _ := weblink.Repo(store.Entity{Kind: KRepo, Platform: platform, Key: key})
	return u
}

func pkgSubject(platform, name string) string { return platform + ":" + clipKey(name) }

func init() {
	register(NPMManifestNames{}, PyPIManifestNames{}, NPMScopeCandidates{}, NPMScopes{}, NPMUserPackages{}, PyPIUserPackages{})
}

// --- collectors ---

// manifestSource is a mirrored company or employee repo whose manifests at
// HEAD can name published packages. Forks are left out: their manifests
// belong to upstream.
func manifestSource(e store.Entity) bool {
	if e.Kind != KRepo || str(e.Data, "artifact") != "" || str(e.Data, "mirror") != "full" ||
		str(e.Data, "mirror_path") == "" || boolean(e.Data, "fork") {
		return false
	}
	sc := RepoScope(e)
	return sc == ScopeCompany || sc == ScopeEmployee
}

// NPMManifestNames looks up the npm names declared in a repo's manifests.
type NPMManifestNames struct{}

func (NPMManifestNames) Name() string                               { return "npm_manifest_names" }
func (NPMManifestNames) Source() string                             { return SrcNPM }
func (NPMManifestNames) Accepts(_ *engine.Env, e store.Entity) bool { return manifestSource(e) }

func (NPMManifestNames) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	mn, err := readRepoManifests(ctx, e)
	if err != nil {
		return err
	}
	r := newPkgRun(env, out, pkgSource{entity: e, company: RepoScope(e) == ScopeCompany, fromManifest: true})
	subject := "repo:" + e.Platform + ":" + e.Key
	for _, g := range mn.gaps {
		out.Gap(subject, g)
	}
	if err := r.recordManifest(mn, "npm"); err != nil {
		return err
	}
	for _, p := range mn.private {
		if err := r.internalNPMName(ctx, p); err != nil {
			return err
		}
	}
	names := mn.npm
	if len(names) > maxPkgNamesPerRepo {
		out.Gap(subject, fmt.Sprintf("%d npm names in manifests, looked up the first %d", len(names), maxPkgNamesPerRepo))
		names = names[:maxPkgNamesPerRepo]
	}
	for _, n := range names {
		if r.src.company {
			if err := r.scopeCandidate(n.Name); err != nil {
				return err
			}
		}
		v, err := r.npmPackage(ctx, n.Name)
		if err != nil {
			return err
		}
		if err := r.leadIf(v, "npm", n.Name); err != nil {
			return err
		}
	}
	return nil
}

// PyPIManifestNames looks up the PyPI names declared in a repo's manifests.
type PyPIManifestNames struct{}

func (PyPIManifestNames) Name() string                               { return "pypi_manifest_names" }
func (PyPIManifestNames) Source() string                             { return SrcPyPI }
func (PyPIManifestNames) Accepts(_ *engine.Env, e store.Entity) bool { return manifestSource(e) }

func (PyPIManifestNames) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	mn, err := readRepoManifests(ctx, e)
	if err != nil {
		return err
	}
	r := newPkgRun(env, out, pkgSource{entity: e, company: RepoScope(e) == ScopeCompany, fromManifest: true})
	if !env.Run.Config.SourceEnabled(SrcNPM) {
		// npm_manifest_names reports the reading gaps of both when it runs.
		for _, g := range mn.gaps {
			out.Gap("repo:"+e.Platform+":"+e.Key, g)
		}
	}
	if err := r.recordManifest(mn, "pypi"); err != nil {
		return err
	}
	names := mn.pypi
	if len(names) > maxPkgNamesPerRepo {
		out.Gap("repo:"+e.Platform+":"+e.Key, fmt.Sprintf("%d PyPI names in manifests, looked up the first %d", len(names), maxPkgNamesPerRepo))
		names = names[:maxPkgNamesPerRepo]
	}
	for _, n := range names {
		v, err := r.pypiPackage(ctx, n.Name)
		if err != nil {
			return err
		}
		if err := r.leadIf(v, "pypi", n.Name); err != nil {
			return err
		}
	}
	return nil
}

// NPMScopeCandidates proposes an npm scope with the same name as each code
// org tied to the company. The name alone proves nothing (anyone can create
// a scope), so the candidate starts at 0 points: npm_scopes looks for a tie
// in its packages, and an untied candidate stays a lead.
type NPMScopeCandidates struct{}

func (NPMScopeCandidates) Name() string   { return "npm_scope_candidates" }
func (NPMScopeCandidates) Source() string { return SrcNPM }

func (NPMScopeCandidates) Accepts(_ *engine.Env, e store.Entity) bool {
	return e.Kind == KOrg && e.Platform != "npm" && e.Platform != "pypi" && e.Points >= engine.Probable &&
		npm.ValidScope(e.Key) == nil
}

func (NPMScopeCandidates) Run(_ context.Context, _ *engine.Env, e store.Entity, out *engine.Out) error {
	id, err := out.Entity(KOrg, "npm", e.Key, e.Key, map[string]any{"candidate": true, "url": npmOrgPage(e.Key)})
	if err != nil {
		return err
	}
	return out.Evidence(id, "same_name_as_company_org", e.Platform+":"+e.Key, 0, "")
}

// NPMScopes lists the packages of an npm scope. In a scope tied to the
// company every package is the company's. An untied scope (a candidate from
// a name) has its first packages checked for a tie, and is otherwise left
// alone: a squatter's scope stays a lead.
type NPMScopes struct{}

func (NPMScopes) Name() string   { return "npm_scopes" }
func (NPMScopes) Source() string { return SrcNPM }

func (NPMScopes) Accepts(_ *engine.Env, e store.Entity) bool {
	return e.Kind == KOrg && e.Platform == "npm" && e.Points >= 0
}

func (NPMScopes) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	r := newPkgRun(env, out, pkgSource{entity: e, company: e.Points >= engine.Probable})
	list, err := r.npm.ScopePackages(ctx, e.Key)
	switch {
	case errors.Is(err, registry.ErrNotFound):
		_, err = out.Entity(KOrg, "npm", e.Key, "", map[string]any{"exists": false})
		return err
	case errors.Is(err, registry.ErrInvalidName):
		out.Gap("org:npm:"+e.Key, "not a valid npm scope name: "+err.Error())
		return nil
	case err != nil:
		return err
	}
	if _, err := out.Entity(KOrg, "npm", e.Key, "", map[string]any{"exists": true, "packages": len(list)}); err != nil {
		return err
	}
	names := scopeFirst(sortedNames(list), e.Key)
	if !r.src.company {
		tied, err := r.probeScope(ctx, names)
		if err != nil || !tied {
			return err
		}
	}
	return r.npmList(ctx, names, maxScopePackages)
}

// probeScope checks the first packages of an untied scope's own (@scope/...)
// packages. A package there that the rule attributes to company people or to
// a company repo ties the scope (tieCompanyPackage), and probeScope reports
// true. Otherwise the leads are written and the scope is left alone, so a
// squatter's scope never gets its packages collected.
func (r *pkgRun) probeScope(ctx context.Context, names []string) (bool, error) {
	scope := r.src.entity.Key
	var own []string
	for _, n := range names {
		if npmScope(n) == scope {
			own = append(own, n)
		}
	}
	probe := own[:min(len(own), maxScopeProbe)]
	// Company people maintaining a package of a scope named like the company
	// make it a company package, which is what ties the scope.
	r.src.company = true
	var leads []verdict
	for _, n := range probe {
		v, err := r.npmPackage(ctx, n)
		if err != nil {
			return false, err
		}
		if v.scope == ScopeCompany {
			e, err := r.env.Store.Entity(r.src.entity.ID)
			if err != nil {
				return false, err
			}
			if e.Points >= engine.Probable {
				return true, nil // npmList judges every package again, as a company scope's
			}
		}
		v.name = n
		leads = append(leads, v)
	}
	r.src.company = false
	for _, v := range leads {
		if err := r.leadIf(v, "npm", v.name); err != nil {
			return false, err
		}
	}
	r.out.Gap("org:npm:"+scope, fmt.Sprintf("untied scope: checked %d of its %d own packages (%d listed), none tied it to the company: lead only", len(probe), len(own), len(names)))
	return false, nil
}

// NPMUserPackages lists the packages of an npm account tied to the company.
// The list holds every package the account can publish, so most need the
// maintainer rule: only packages whose current maintainers are all company
// people are collected, plus third-party packages an employee published with
// a company address (work_email_commits, those versions only).
type NPMUserPackages struct{}

func (NPMUserPackages) Name() string   { return "npm_user_packages" }
func (NPMUserPackages) Source() string { return SrcNPM }

func (NPMUserPackages) Accepts(_ *engine.Env, e store.Entity) bool {
	return e.Kind == KAccount && e.Platform == "npm" && e.Points >= engine.Probable
}

func (NPMUserPackages) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	site, err := linkedFromSite(env, e)
	if err != nil {
		return err
	}
	r := newPkgRun(env, out, pkgSource{entity: e, company: site})
	list, err := r.npm.UserPackages(ctx, firstNonEmpty(str(e.Data, "name"), e.Label, e.Key))
	switch {
	case errors.Is(err, registry.ErrNotFound):
		_, err = out.Entity(KAccount, "npm", e.Key, "", map[string]any{"exists": false})
		return err
	case errors.Is(err, registry.ErrInvalidName):
		out.Gap("account:npm:"+e.Key, "not a valid npm user name: "+err.Error())
		return nil
	case err != nil:
		return err
	}
	if _, err := out.Entity(KAccount, "npm", e.Key, "", map[string]any{"exists": true, "packages": len(list)}); err != nil {
		return err
	}
	return r.npmList(ctx, sortedNames(list), maxAccountPackages)
}

// npmList judges each name, up to max of them, and writes the leads.
func (r *pkgRun) npmList(ctx context.Context, names []string, max int) error {
	if len(names) > max {
		r.out.Gap(r.src.subject(), fmt.Sprintf("%d packages listed, looked up the first %d", len(names), max))
		names = names[:max]
	}
	for _, n := range names {
		v, err := r.npmPackage(ctx, n)
		if err != nil {
			return err
		}
		if err := r.leadIf(v, "npm", n); err != nil {
			return err
		}
	}
	return nil
}

// PyPIUserPackages lists the projects of a PyPI account tied to the company
// through XML-RPC user_packages, the only listing PyPI offers. XML-RPC is
// "planned for deprecation": any failure there is a gap, never a job error.
type PyPIUserPackages struct{}

func (PyPIUserPackages) Name() string   { return "pypi_user_packages" }
func (PyPIUserPackages) Source() string { return SrcPyPI }

func (PyPIUserPackages) Accepts(_ *engine.Env, e store.Entity) bool {
	return e.Kind == KAccount && e.Platform == "pypi" && e.Points >= engine.Probable
}

func (PyPIUserPackages) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	site, err := linkedFromSite(env, e)
	if err != nil {
		return err
	}
	r := newPkgRun(env, out, pkgSource{entity: e, company: site})
	roles, err := r.pypi.UserPackages(ctx, firstNonEmpty(str(e.Data, "name"), e.Label, e.Key))
	switch {
	case fatalPkgErr(ctx, err):
		return err
	case err != nil:
		out.Gap("account:pypi:"+e.Key, "project list unavailable (XML-RPC user_packages): "+err.Error())
		return nil
	}
	seen := map[string]bool{}
	var names []string
	for _, ro := range roles {
		if n := pypi.Normalize(ro.Project); ro.Project != "" && !seen[n] {
			seen[n] = true
			names = append(names, ro.Project)
		}
	}
	sort.Strings(names)
	if len(names) > maxAccountPackages {
		out.Gap("account:pypi:"+e.Key, fmt.Sprintf("%d projects listed, looked up the first %d", len(names), maxAccountPackages))
		names = names[:maxAccountPackages]
	}
	for _, n := range names {
		v, err := r.pypiPackage(ctx, n)
		if err != nil {
			return err
		}
		if err := r.leadIf(v, "pypi", n); err != nil {
			return err
		}
	}
	return nil
}

// --- shared state of one job ---

// pkgSource is the entity whose expansion led to a package name.
type pkgSource struct {
	entity store.Entity
	// company: the source is the company's own (a company repo, a scope tied
	// to the company, an account the company's site links). A package whose
	// maintainers are all company people is then a company package, not an
	// employee's.
	company bool
	// fromManifest: the names come from the source repo's manifests.
	fromManifest bool
}

func (s pkgSource) subject() string {
	return s.entity.Kind + ":" + s.entity.Platform + ":" + s.entity.Key
}

type pkgRun struct {
	env      *engine.Env
	out      *engine.Out
	npm      *npm.Client
	pypi     *pypi.Client
	versions int
	src      pkgSource
	leads    int
	// docs caches packuments for the job, so judging a package again (a
	// scope that became the company's mid-job) costs no request.
	docs map[string]npmDoc
	// orgGaps: PyPI organizations whose no-listing gap this job wrote.
	orgGaps map[int64]bool
}

func newPkgRun(env *engine.Env, out *engine.Out, src pkgSource) *pkgRun {
	return &pkgRun{env: env, out: out, npm: npmClient(env), pypi: pypiClient(env),
		versions: envInt(pkgVersionsVar, pkgVersionsDef), src: src, docs: map[string]npmDoc{}, orgGaps: map[int64]bool{}}
}

// verdict is the attribution of one package.
type verdict struct {
	name    string
	scope   string // company, employee or work_email_commits; "" means not collected
	feature string // evidence on the package repo
	value   string
	link    int64   // company or employee repo the package links to, 0 for none
	owners  []int64 // entities that own the package
	authors []string
	lead    string // lead code when scope is ""
}

// leadIf records a package that was not collected as a lead: a gap in the
// report and an entry in the source's data.package_leads.
func (r *pkgRun) leadIf(v verdict, platform, name string) error {
	if v.scope != "" || v.lead == "" {
		return nil
	}
	r.out.Gap(pkgSubject(platform, name)+" (from "+r.src.subject()+")", leadText[v.lead])
	if r.leads >= maxPkgLeadsRecorded {
		return nil
	}
	r.leads++
	e := r.src.entity
	_, err := r.out.Entity(e.Kind, e.Platform, e.Key, "", map[string]any{"package_leads": map[string]any{platform + ":" + name: v.lead}})
	return err
}

func (r *pkgRun) seed(addr string) bool { return r.env.Run.Config.IsSeedDomain(names.Host(addr)) }

// entityPoints returns an entity's id and score, 0 and 0 when it does not exist.
func (r *pkgRun) entityPoints(kind, platform, key string) (int64, float64, error) {
	id, err := r.env.Store.Lookup(kind, platform, key)
	if err != nil || id == 0 {
		return 0, 0, err
	}
	e, err := r.env.Store.Entity(id)
	if err != nil {
		return 0, 0, err
	}
	return id, e.Points, nil
}

// tiedOrg returns a scope or organization tied to the company (probable+).
func (r *pkgRun) tiedOrg(platform, key string) (int64, error) {
	id, pts, err := r.entityPoints(KOrg, platform, strings.ToLower(key))
	if err != nil || pts < engine.Probable {
		return 0, err
	}
	return id, nil
}

// scopeStronglyTied reports whether something other than repository links
// ties a scope or organization to the company: a package maintained by
// company people, or any other scored evidence.
func (r *pkgRun) scopeStronglyTied(orgID int64) (bool, error) {
	evs, err := r.env.Store.Evidence(orgID)
	if err != nil {
		return false, err
	}
	for _, ev := range evs {
		if ev.Points > 0 && !(ev.Feature == "scope_package_tied_to_company" && ev.Points <= ptsScopeTiedLink) {
			return true, nil
		}
	}
	return false, nil
}

// tiedAccount returns a registry account tied to the company (probable+).
func (r *pkgRun) tiedAccount(platform, user string) (int64, error) {
	id, pts, err := r.entityPoints(KAccount, platform, strings.ToLower(strings.TrimSpace(user)))
	if err != nil || pts < engine.Probable {
		return 0, err
	}
	return id, nil
}

// linkedRepo returns the first company or employee repo among refs whose own
// manifests name the package (data.package_names, written by the manifest
// collectors before any lookup).
func (r *pkgRun) linkedRepo(refs []registry.RepoRef, platform, name string) (store.Entity, error) {
	for _, ref := range refs {
		if ref.Platform == "" || ref.Key == "" {
			continue
		}
		id, err := r.env.Store.Lookup(KRepo, ref.Platform, RepoKey(ref.Platform, ref.Key))
		if err != nil {
			return store.Entity{}, err
		}
		if id == 0 {
			continue
		}
		e, err := r.env.Store.Entity(id)
		if err != nil {
			return store.Entity{}, err
		}
		if sc := RepoScope(e); sc != ScopeCompany && sc != ScopeEmployee {
			continue
		}
		if ns, _ := e.Data["package_names"].(map[string]any); ns[platform+":"+name] == true {
			return e, nil
		}
	}
	return store.Entity{}, nil
}

// linkedFromSite reports whether the company's site links the entity.
func linkedFromSite(env *engine.Env, e store.Entity) (bool, error) {
	evs, err := env.Store.Evidence(e.ID)
	if err != nil {
		return false, err
	}
	for _, ev := range evs {
		if ev.Feature == "linked_from_company_site" && ev.Points > 0 {
			return true, nil
		}
	}
	return false, nil
}

// registryAccount upserts a registry account. 0 for a name the registry
// could not have issued.
func (r *pkgRun) registryAccount(platform, user, addr string) (int64, error) {
	user = strings.TrimSpace(user)
	page := ""
	switch platform {
	case "npm":
		if npm.ValidUser(user) != nil {
			return 0, nil
		}
		page = npmUserPage(user)
	case "pypi":
		if pypi.ValidUser(user) != nil {
			return 0, nil
		}
		page = pypiUserPage(user)
	}
	data := map[string]any{"name": user, "url": page}
	if addr != "" {
		// The address the registry holds for the account. report's
		// loadAffiliation counts it as the account holder's address.
		data["registry_emails"] = map[string]any{addr: true}
	}
	return r.out.Entity(KAccount, platform, strings.ToLower(user), user, data)
}

// anchorPerson finds or creates the person behind a seed-domain address.
// The address and the person sit at the anchored depth (engine.AnchorDepth)
// wherever the package was found. A person is created only from a real name,
// and never for a role mailbox. The address is stored either way.
func (r *pkgRun) anchorPerson(addr, name string) (pid, eid int64, err error) {
	n, named := people.ParseName(name)
	if pid, _, err = ownerOrCreateAt(r.env, r.out, addr, n, named, "", engine.AnchorDepth); err != nil {
		return 0, 0, err
	}
	eid, err = linkEmailAt(r.out, pid, addr, nil, engine.AnchorDepth)
	if people.IsRoleAddress(addr) {
		pid = 0
	}
	return pid, eid, err
}

// addressEvidence puts one fact about a seed-domain address on the address
// and on its person.
func (r *pkgRun) addressEvidence(pid, eid int64, feature, addr, where string, pts float64, url string) error {
	if pid != 0 {
		if err := r.out.Evidence(pid, feature, addr, pts, url); err != nil {
			return err
		}
	}
	return r.out.Evidence(eid, feature, where, pts, url)
}

// --- npm ---

// npmDoc is what the registry says about one npm package.
type npmDoc struct {
	p      *npm.Packument
	latest *npm.Version // nil when the package has no version
	// abbrev: the full document was over the fetch size cap, so the
	// abbreviated one (no people, no times) plus the latest version
	// document stand in for it.
	abbrev bool
}

func (r *pkgRun) loadNPM(ctx context.Context, name string) (npmDoc, error) {
	if d, ok := r.docs[name]; ok {
		return d, nil
	}
	d, err := r.fetchNPM(ctx, name)
	if err == nil {
		r.docs[name] = d
	}
	return d, err
}

func (r *pkgRun) fetchNPM(ctx context.Context, name string) (npmDoc, error) {
	p, err := r.npm.Packument(ctx, name, false)
	abbrev := false
	if errors.Is(err, registry.ErrTooLarge) {
		abbrev = true
		p, err = r.npm.Packument(ctx, name, true)
	}
	if err != nil {
		return npmDoc{}, err
	}
	d := npmDoc{p: p, abbrev: abbrev}
	tag := p.DistTags["latest"]
	if p.Versions[tag] == nil {
		keys := p.VersionKeys()
		if len(keys) == 0 {
			return d, nil
		}
		tag = keys[len(keys)-1]
	}
	d.latest = p.Versions[tag]
	if abbrev {
		v, err := r.npm.Version(ctx, name, tag)
		if err != nil {
			return npmDoc{}, fmt.Errorf("latest version document: %w", err)
		}
		d.latest = v
	}
	return d, nil
}

// maintainers are the package's current maintainers.
func (d npmDoc) maintainers() npm.People {
	if !d.abbrev && len(d.p.Maintainers) > 0 {
		return d.p.Maintainers
	}
	if d.latest != nil {
		return d.latest.Maintainers
	}
	return nil
}

func (d npmDoc) contacts() []npm.Contact {
	if d.abbrev {
		if d.latest == nil {
			return nil
		}
		return d.latest.Contacts()
	}
	return d.p.Contacts()
}

func (d npmDoc) repoRefs() []registry.RepoRef {
	var out []registry.RepoRef
	for _, rp := range []npm.Repository{d.p.Repository, latestRepo(d.latest)} {
		if ref, ok := rp.Ref(); ok {
			out = append(out, ref)
		}
	}
	return out
}

func latestRepo(v *npm.Version) npm.Repository {
	if v == nil {
		return npm.Repository{}
	}
	return v.Repository
}

// npmPackage looks a name up, records what its metadata says about people,
// and collects it when it is attributed. The verdict says which.
func (r *pkgRun) npmPackage(ctx context.Context, name string) (verdict, error) {
	if err := npm.ValidName(name); err != nil {
		r.out.Gap(pkgSubject("npm", name), "skipped: "+err.Error())
		return verdict{}, nil
	}
	d, err := r.loadNPM(ctx, name)
	switch {
	case errors.Is(err, registry.ErrNotFound):
		return verdict{lead: leadNotPublic}, nil
	case fatalPkgErr(ctx, err):
		return verdict{}, err
	case err != nil:
		r.out.Gap(pkgSubject("npm", name), "lookup failed: "+err.Error())
		return verdict{}, nil
	}
	if d.abbrev {
		r.out.Gap(pkgSubject("npm", name), "full package document over the size cap: used the abbreviated one, so versions were chosen by number, not by date")
	}
	if err := r.npmVerified(name, d); err != nil {
		return verdict{}, err
	}
	v, err := r.judgeNPM(name, d)
	if err != nil || v.scope == "" {
		return v, err
	}
	if err := r.npmDeclared(name, d); err != nil {
		return v, err
	}
	return v, r.collectNPM(name, d, v)
}

// npmVerified records the identity facts of the registry-verified addresses
// (maintainers, publishers, approvers), whatever the package's attribution:
// the registry vouches for these.
func (r *pkgRun) npmVerified(name string, d npmDoc) error {
	page := npmPage(name)
	real := realNames(d.contacts())
	for _, c := range d.contacts() {
		if !c.Verified || c.Bot {
			continue
		}
		addr, ok := people.NormAddr(c.Email)
		if !ok {
			continue
		}
		if r.seed(addr) {
			if err := r.npmWorkAddress(name, c.Name, addr, real[addr], page); err != nil {
				return err
			}
			continue
		}
		// A personal address equal to one already tied to a person: the
		// registry vouches that the account holds it, but how the address
		// was tied to the person (a breach record, a profile) decides how
		// sure that is. 6 alone links probable (maybe_same_as), never
		// confirmed, and says nothing about the company.
		pid, err := personForEmail(r.env, addr)
		if err != nil || pid == 0 {
			if err != nil {
				return err
			}
			continue
		}
		aid, err := r.registryAccount("npm", c.Name, addr)
		if err != nil {
			return err
		}
		if err := r.out.Match(pid, aid, "package_email_is_personal_address", addr, mPkgPersonalAddress, page); err != nil {
			return err
		}
	}
	return nil
}

// npmWorkAddress: an npm account verified with a seed-domain address. The
// account is the company's (or an employee's), and the address is a work
// address, wherever in the package history it appears.
func (r *pkgRun) npmWorkAddress(pkg, user, addr, realName, page string) error {
	pid, eid, err := r.anchorPerson(addr, realName)
	if err != nil {
		return err
	}
	if err := r.addressEvidence(pid, eid, "package_email_on_company_domain", addr, "npm:"+pkg, ptsPkgVerifiedEmail, page); err != nil {
		return err
	}
	aid, err := r.registryAccount("npm", user, addr)
	if err != nil || aid == 0 {
		return err
	}
	if err := r.out.Evidence(aid, "registry_email_on_company_domain", addr, ptsPkgVerifiedEmail, page); err != nil {
		return err
	}
	return r.out.Match(pid, aid, "package_email_is_work_email", addr, mPkgWorkEmail, page)
}

// npmDeclared records the self-declared seed-domain addresses (author,
// contributors) of an attributed package. Only attributed packages count:
// anyone can write a company address into their own package.json.
func (r *pkgRun) npmDeclared(name string, d npmDoc) error {
	page := npmPage(name)
	for _, c := range d.contacts() {
		if c.Verified || c.Bot {
			continue
		}
		addr, ok := people.NormAddr(c.Email)
		if !ok || !r.seed(addr) {
			continue
		}
		pid, eid, err := r.anchorPerson(addr, c.Name)
		if err != nil {
			return err
		}
		if err := r.addressEvidence(pid, eid, "manifest_lists_company_address", addr, "npm:"+name, ptsPkgListedAddress, page); err != nil {
			return err
		}
	}
	return nil
}

// realNames maps an address to the display name a self-declared entry gives
// it. Verified entries carry the npm user name, not a person's name.
func realNames(cs []npm.Contact) map[string]string {
	out := map[string]string{}
	for _, c := range cs {
		if c.Verified || c.Name == "" {
			continue
		}
		if a, ok := people.NormAddr(c.Email); ok && out[a] == "" {
			out[a] = c.Name
		}
	}
	return out
}

// npmScope returns the scope of "@scope/name", "" for an unscoped name.
func npmScope(name string) string {
	if rest, ok := strings.CutPrefix(name, "@"); ok {
		s, _, _ := strings.Cut(rest, "/")
		return s
	}
	return ""
}

// judgeNPM applies the attribution rule (packages SPEC 5.3) to one package.
func (r *pkgRun) judgeNPM(name string, d npmDoc) (verdict, error) {
	if d.p.Time.Unpublished != nil || len(d.p.Versions) == 0 {
		return verdict{lead: leadUnpublished}, nil
	}
	if s := npmScope(name); s != "" {
		org, err := r.tiedOrg("npm", s)
		if err != nil {
			return verdict{}, err
		}
		if org != 0 {
			v := verdict{scope: ScopeCompany, feature: "package_in_company_scope", value: "@" + s, owners: []int64{org}}
			return v, r.withLink(&v, name, d)
		}
	}
	link, err := r.linkedRepo(d.repoRefs(), "npm", name)
	if err != nil {
		return verdict{}, err
	}
	tied, outside, owners, err := r.npmMaintainers(d)
	if err != nil {
		return verdict{}, err
	}
	switch {
	case link.ID != 0:
		return verdict{scope: RepoScope(link), feature: "package_links_company_repo", value: link.Platform + ":" + link.Key, link: link.ID, owners: owners}, nil
	case tied > 0 && outside == 0:
		return verdict{scope: r.peopleScope(), feature: "package_maintained_by_company_people", value: fmt.Sprint(tied), owners: owners}, nil
	case tied > 0:
		authors := r.workPublishers(d)
		if len(authors) == 0 {
			return verdict{lead: leadCoMaintained}, nil
		}
		return verdict{scope: ScopeWorkEmail, feature: "package_published_with_company_address", value: strings.Join(authors, ", "), owners: owners, authors: authors}, nil
	}
	return verdict{lead: leadNameOnly}, nil
}

// withLink adds the source edge of a package attributed some other way.
func (r *pkgRun) withLink(v *verdict, name string, d npmDoc) error {
	link, err := r.linkedRepo(d.repoRefs(), "npm", name)
	v.link = link.ID
	return err
}

// peopleScope is the scope of a package maintained only by company people:
// the company's when it came from a company source, else an employee's.
func (r *pkgRun) peopleScope() string {
	if r.src.company {
		return ScopeCompany
	}
	return ScopeEmployee
}

// npmMaintainers sorts the current human maintainers into company people
// (a seed-domain account address, or an account tied to the company) and
// outsiders. owners are the accounts of the company people.
func (r *pkgRun) npmMaintainers(d npmDoc) (tied, outside int, owners []int64, err error) {
	for _, m := range d.maintainers() {
		if npm.IsBot(m.Name, m.Email) {
			continue
		}
		addr, ok := people.NormAddr(m.Email)
		id, err := r.tiedAccount("npm", m.Name)
		if err != nil {
			return 0, 0, nil, err
		}
		if id == 0 && ok && r.seed(addr) {
			// npmVerified made the account just before, from this address.
			if id, err = r.registryAccount("npm", m.Name, addr); err != nil {
				return 0, 0, nil, err
			}
		}
		if id == 0 && !(ok && r.seed(addr)) {
			outside++
			continue
		}
		tied++
		if id != 0 {
			owners = append(owners, id)
		}
	}
	return tied, outside, owners, nil
}

// workPublishers are the seed-domain addresses that published a version
// (_npmUser, or the approver of a trusted publish).
func (r *pkgRun) workPublishers(d npmDoc) []string {
	set := map[string]bool{}
	for _, c := range d.contacts() {
		if c.Role != npm.RolePublisher && c.Role != npm.RoleApprover || c.Bot {
			continue
		}
		if a, ok := people.NormAddr(c.Email); ok && r.seed(a) {
			set[a] = true
		}
	}
	return sortedSet(set)
}

// collectNPM writes the package repo, its scope, owners and chosen versions.
func (r *pkgRun) collectNPM(name string, d npmDoc, v verdict) error {
	page := npmPage(name)
	vs, skipped, gaps := r.chooseNPM(d, v.authors)
	data := map[string]any{
		"artifact": "npm", "url": page, "registry": RegistryBases.NPM, "name": name,
		"versions": vs, "versions_total": len(d.p.Versions), "versions_skipped": skipped,
		"discovered_from": r.src.subject(), "attribution": v.feature,
	}
	if d.latest != nil {
		data["latest"] = string(d.latest.Version)
	}
	if u := d.p.Repository.URL; u != "" {
		clean, had := StripUserinfo(u)
		data["repository"] = clipKey(clean)
		if had {
			gaps = append(gaps, "repository URL carried credentials: stripped, never used")
		}
	}
	if v.feature == "package_in_company_scope" {
		// Only members of an npm org publish under its scope, so the
		// maintainers of a company scope's package are company people. A
		// scope tied only through repository links is weaker: anyone can
		// register an unclaimed scope and point its packages at a company
		// repo that names them. Its maintainers stay leads until people or
		// other evidence tie the scope.
		rolePts := float64(ptsPkgCompanyRole)
		if len(v.owners) > 0 {
			strong, err := r.scopeStronglyTied(v.owners[0])
			if err != nil {
				return err
			}
			if !strong {
				rolePts = ptsPkgLinkScopeRole
				gaps = append(gaps, "scope is tied to the company only by repository links: maintainers kept as leads (check that the scope is the company's)")
			}
		}
		for _, m := range d.maintainers() {
			if npm.IsBot(m.Name, m.Email) {
				continue
			}
			aid, err := r.registryAccount("npm", m.Name, "")
			if err != nil {
				return err
			}
			if aid == 0 {
				continue
			}
			if err := r.out.Evidence(aid, "maintains_company_package", name, rolePts, page); err != nil {
				return err
			}
			v.owners = append(v.owners, aid)
		}
	}
	return r.writePackage("npm", RepoKey("npm", name), name, page, data, v, gaps)
}

// writePackage upserts a collected package with its scope, evidence, edges
// and allowed authors. Shared by npm and PyPI.
func (r *pkgRun) writePackage(platform, key, label, page string, data map[string]any, v verdict, gaps []string) error {
	before, known, err := r.versionList(platform, key)
	if err != nil {
		return err
	}
	id, err := r.out.Entity(KRepo, platform, key, label, data)
	if err != nil {
		return err
	}
	if after, _ := json.Marshal(data["versions"]); known && string(after) != before {
		// The registry lists other versions than when the package was last
		// collected (a new release, a removed one): artifact_mirror builds
		// from the new list.
		if err := r.env.Store.ResetJobs(id, ArtifactMirror{}.Name()); err != nil {
			return err
		}
	}
	if err := r.scopePackage(platform, key, id, v.scope); err != nil {
		return err
	}
	if err := r.out.Evidence(id, v.feature, v.value, 0, page); err != nil {
		return err
	}
	for _, o := range v.owners {
		if err := r.out.Edge(o, id, "owns"); err != nil {
			return err
		}
	}
	if v.link != 0 {
		if err := r.out.Edge(id, v.link, "source"); err != nil {
			return err
		}
	}
	if r.src.fromManifest {
		if err := r.out.Edge(r.src.entity.ID, id, "names_package"); err != nil {
			return err
		}
	}
	for _, a := range v.authors {
		if err := allowAuthor(r.env, r.out, id, a, nil, "artifact_published_by_employee", page); err != nil {
			return err
		}
	}
	for _, g := range gaps {
		r.out.Gap(pkgSubject(platform, key), g)
	}
	if v.scope == ScopeCompany {
		return r.tieCompanyPackage(platform, key, v)
	}
	return nil
}

// scopePackage sets a package's scope. setScope never replaces employee, so a
// package first found through an employee's account and later through a
// company scope or organization is upgraded here, the way github_orgs
// upgrades a repo, and artifact_mirror runs again if it already ran.
func (r *pkgRun) scopePackage(platform, key string, id int64, scope string) error {
	if scope != ScopeCompany {
		return setScope(r.env, r.out, id, scope)
	}
	if _, err := r.out.Entity(KRepo, platform, key, "", map[string]any{"scope": ScopeCompany}); err != nil {
		return err
	}
	return upgradeToCompany(r.env, r.out, id)
}

// versionList is the stored data.versions of a package as JSON, and whether
// the package was collected before.
func (r *pkgRun) versionList(platform, key string) (string, bool, error) {
	id, err := r.env.Store.Lookup(KRepo, platform, key)
	if err != nil || id == 0 {
		return "", false, err
	}
	e, err := r.env.Store.Entity(id)
	if err != nil {
		return "", false, err
	}
	if _, ok := e.Data["versions"]; !ok {
		return "", false, nil
	}
	b, err := json.Marshal(e.Data["versions"])
	return string(b), true, err
}

// tieCompanyPackage records what a company package says about the accounts
// and scope around it: the npm scope of a company package is the company's.
// A scope that crosses the probable line here gets its listing job again.
// A repository link alone makes the scope probable, so its packages are
// listed, but it does not promote the scope's maintainers (collectNPM).
func (r *pkgRun) tieCompanyPackage(platform, name string, v verdict) error {
	if platform != "npm" || v.feature == "package_in_company_scope" {
		return nil
	}
	s := npmScope(name)
	if s == "" {
		return nil
	}
	pts := float64(ptsScopeTiedLink)
	if v.feature == "package_maintained_by_company_people" {
		pts = ptsScopeTiedPeople
	}
	id, before, err := r.entityPoints(KOrg, "npm", s)
	if err != nil {
		return err
	}
	if id == 0 {
		if id, err = r.out.Entity(KOrg, "npm", s, s, map[string]any{"url": npmOrgPage(s)}); err != nil {
			return err
		}
	}
	strongBefore, err := r.scopeStronglyTied(id)
	if err != nil {
		return err
	}
	if err := r.out.Evidence(id, "scope_package_tied_to_company", name, pts, npmPage(name)); err != nil {
		return err
	}
	_, after, err := r.entityPoints(KOrg, "npm", s)
	if err != nil || id == r.src.entity.ID || after < engine.Probable {
		return err
	}
	// The listing runs again when the scope first becomes probable, and when
	// a link-only tie first gets stronger evidence: the second pass promotes
	// the maintainers the first one kept as leads.
	strongAfter, err := r.scopeStronglyTied(id)
	if err != nil || (before >= engine.Probable && (strongBefore || !strongAfter)) {
		return err
	}
	return r.env.Store.ResetJobs(id, NPMScopes{}.Name())
}

// scopeCandidate proposes the scope of a scoped name found in a company
// manifest. Like a name-alike scope it starts at 0 points.
func (r *pkgRun) scopeCandidate(name string) error {
	s := npmScope(name)
	if s == "" || npm.ValidScope(s) != nil {
		return nil
	}
	id, err := r.out.Entity(KOrg, "npm", s, s, map[string]any{"candidate": true, "url": npmOrgPage(s)})
	if err != nil {
		return err
	}
	return r.out.Evidence(id, "scope_named_in_company_manifest", r.src.entity.Platform+":"+r.src.entity.Key, 0, "")
}

// chooseNPM picks the versions artifact_mirror builds: the newest
// MUNCHER_PKG_VERSIONS by publish time, the first one, the latest tag, and
// for a work-email package the versions an allowed author published. Each
// file URL is checked against the registry's tarball hosts: a URL elsewhere
// is refused and becomes a gap.
func (r *pkgRun) chooseNPM(d npmDoc, authors []string) (vs []any, skipped map[string]any, gaps []string) {
	chosen := map[string]bool{}
	for _, rel := range registry.Select(d.p.Releases(), r.versions) {
		chosen[rel.Version] = true
	}
	if d.latest != nil {
		if v := d.p.Versions[string(d.latest.Version)]; v != nil && v.Dist.Tarball != "" {
			chosen[string(d.latest.Version)] = true
		}
	}
	allowed := map[string]bool{}
	for _, a := range authors {
		allowed[a] = true
	}
	extra := 0
	for _, k := range d.p.VersionKeys() {
		pub := d.p.Versions[k].NPMUser
		if pub == nil || chosen[k] || extra >= r.versions {
			continue
		}
		if a, ok := people.NormAddr(string(pub.Email)); ok && allowed[a] {
			chosen[k] = true
			extra++
		}
	}
	skipped = map[string]any{}
	for _, k := range chainOrder(chosen, d.p.Time.Versions) {
		v := d.p.Versions[k]
		dl, err := r.npm.Download(v)
		if err != nil {
			skipped[skipReason(err)] = pkgInt(skipped[skipReason(err)]) + 1
			gaps = append(gaps, "version "+clipKey(k)+" not chosen: "+err.Error())
			continue
		}
		e := map[string]any{
			"version": k, "deprecated": v.Deprecated.Is,
			"files": []any{map[string]any{"url": dl.URL, "filename": dl.Filename, "digest": dl.Digest, "size": dl.Size, "kind": "tgz"}},
		}
		if t := d.p.Time.Versions[k]; !t.IsZero() {
			e["time"] = t.Format(time.RFC3339)
		}
		if pub := v.NPMUser; pub != nil && (pub.Name != "" || pub.Email != "") {
			e["publisher"] = strings.TrimSpace(string(pub.Name) + " <" + string(pub.Email) + ">")
		}
		vs = append(vs, e)
	}
	if len(vs) == 0 {
		gaps = append(gaps, "no downloadable version")
	}
	return vs, skipped, gaps
}

// chainOrder sorts versions oldest first: by time, versions without one
// after the dated ones in version order. artifact_mirror builds in this order.
func chainOrder(set map[string]bool, times map[string]time.Time) []string {
	ks := sortedSet(set)
	sort.SliceStable(ks, func(i, j int) bool {
		ti, tj := times[ks[i]], times[ks[j]]
		if ti.IsZero() != tj.IsZero() {
			return tj.IsZero()
		}
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return registry.CompareVersions(ks[i], ks[j]) < 0
	})
	return ks
}

func skipReason(err error) string {
	switch {
	case errors.Is(err, registry.ErrUnsafeURL):
		return "download URL refused"
	case errors.Is(err, registry.ErrMalformed):
		return "bad digest"
	}
	return "other"
}

func pkgInt(v any) int {
	n, _ := v.(int)
	return n
}

// internalNPMName handles a name that publishes to a private registry. The
// private registry is never contacted. One request to the public registry
// (counted in the budget) tells whether the name is free there, which is
// the dependency-confusion signal. Nothing more is looked up.
func (r *pkgRun) internalNPMName(ctx context.Context, p privateName) error {
	if npm.ValidName(p.name) != nil {
		return nil
	}
	_, err := r.npm.Version(ctx, p.name, "latest")
	code := leadInternalUsed
	switch {
	case errors.Is(err, registry.ErrNotFound):
		code = leadInternalFree
	case fatalPkgErr(ctx, err):
		return err
	case err != nil:
		r.out.Gap(pkgSubject("npm", p.name), "public lookup of an internal name failed: "+err.Error())
		return nil
	}
	return r.leadIf(verdict{lead: code}, "npm", p.name)
}

// --- PyPI ---

// pypiDoc is what PyPI says about one project.
type pypiDoc struct {
	p     *pypi.Project
	files map[string][]pypi.File // version -> files
}

func (r *pkgRun) loadPyPI(ctx context.Context, name string) (pypiDoc, error) {
	p, err := r.pypi.Project(ctx, name)
	if err != nil {
		return pypiDoc{}, err
	}
	d := pypiDoc{p: p, files: p.Releases}
	if len(p.Releases) > 0 {
		return d, nil
	}
	// The releases field is deprecated. Without it the Simple API lists the files.
	s, err := r.pypi.Simple(ctx, name)
	if err != nil {
		return pypiDoc{}, fmt.Errorf("file list: %w", err)
	}
	d.files = map[string][]pypi.File{}
	for _, v := range s.Versions {
		d.files[v] = nil
	}
	for _, f := range s.Files {
		if v := pypi.FileVersion(s.Name, f.Filename); v != "" {
			d.files[v] = append(d.files[v], f)
		}
	}
	return d, nil
}

func (d pypiDoc) roleUsers() []string {
	if d.p.Ownership == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, ro := range d.p.Ownership.Roles {
		if k := strings.ToLower(ro.User); ro.User != "" && !seen[k] {
			seen[k] = true
			out = append(out, ro.User)
		}
	}
	return out
}

func (d pypiDoc) org() string {
	if d.p.Ownership == nil {
		return ""
	}
	return strings.TrimSpace(d.p.Ownership.Organization)
}

// pypiPackage looks a project up and collects it when it is attributed.
func (r *pkgRun) pypiPackage(ctx context.Context, name string) (verdict, error) {
	if err := pypi.ValidName(name); err != nil {
		r.out.Gap(pkgSubject("pypi", name), "skipped: "+err.Error())
		return verdict{}, nil
	}
	d, err := r.loadPyPI(ctx, name)
	switch {
	case errors.Is(err, registry.ErrNotFound):
		return verdict{lead: leadNotPublic}, nil
	case fatalPkgErr(ctx, err):
		return verdict{}, err
	case err != nil:
		r.out.Gap(pkgSubject("pypi", name), "lookup failed: "+err.Error())
		return verdict{}, nil
	}
	v, err := r.judgePyPI(d)
	if err != nil || v.scope == "" {
		return v, err
	}
	return v, r.collectPyPI(d, v)
}

// judgePyPI applies the attribution rule to one project. PyPI addresses are
// all self-declared, so they never attribute a project. The organization and
// the role users come from the registry.
func (r *pkgRun) judgePyPI(d pypiDoc) (verdict, error) {
	norm := pypi.Normalize(d.p.Info.Name)
	if o := d.org(); o != "" {
		id, err := r.tiedOrg("pypi", o)
		if err != nil {
			return verdict{}, err
		}
		if id != 0 {
			v := verdict{scope: ScopeCompany, feature: "package_in_company_organization", value: o, owners: []int64{id}}
			link, err := r.linkedRepo(d.p.Info.RepoRefs(), "pypi", norm)
			v.link = link.ID
			return v, err
		}
	}
	link, err := r.linkedRepo(d.p.Info.RepoRefs(), "pypi", norm)
	if err != nil {
		return verdict{}, err
	}
	if link.ID != 0 {
		return verdict{scope: RepoScope(link), feature: "package_links_company_repo", value: link.Platform + ":" + link.Key, link: link.ID}, nil
	}
	users := d.roleUsers()
	var owners []int64
	for _, u := range users {
		id, err := r.tiedAccount("pypi", u)
		if err != nil {
			return verdict{}, err
		}
		if id != 0 {
			owners = append(owners, id)
		}
	}
	if len(users) > 0 && len(owners) == len(users) {
		return verdict{scope: r.peopleScope(), feature: "package_maintained_by_company_people", value: fmt.Sprint(len(users)), owners: owners}, nil
	}
	for _, a := range d.p.Info.Addresses() {
		if n, ok := people.NormAddr(a.Email); ok && r.seed(n) {
			return verdict{lead: leadSelfDeclared}, nil
		}
	}
	return verdict{lead: leadNameOnly}, nil
}

// collectPyPI writes an attributed project, its owners, and the identity
// facts of its metadata.
func (r *pkgRun) collectPyPI(d pypiDoc, v verdict) error {
	in := d.p.Info
	norm := pypi.Normalize(in.Name)
	page := pypiPage(norm)
	users := d.roleUsers()
	accounts := make([]int64, 0, len(users))
	for _, u := range users {
		id, err := r.registryAccount("pypi", u, "")
		if err != nil {
			return err
		}
		if id == 0 {
			continue
		}
		accounts = append(accounts, id)
		if v.scope == ScopeCompany {
			if err := r.out.Evidence(id, "role_on_company_package", norm, ptsPkgCompanyRole, page); err != nil {
				return err
			}
		}
	}
	if o := d.org(); o != "" && v.scope == ScopeCompany {
		id, err := r.out.Entity(KOrg, "pypi", strings.ToLower(o), o, map[string]any{"url": pypiOrgPage(o)})
		if err != nil {
			return err
		}
		if err := r.out.Evidence(id, "owns_company_package", norm, ptsPkgCompanyRole, page); err != nil {
			return err
		}
		v.owners = append(v.owners, id)
		if !r.orgGaps[id] {
			r.orgGaps[id] = true
			r.out.Gap("org:pypi:"+strings.ToLower(o), "PyPI has no API that lists an organization's projects: only projects found through manifests and role users are collected")
		}
	}
	if len(v.owners) == 0 {
		v.owners = accounts
	}
	if err := r.pypiDeclared(d, norm, page, accounts); err != nil {
		return err
	}
	vs, skipped, gaps := r.choosePyPI(d)
	data := map[string]any{
		"artifact": "pypi", "url": page, "registry": RegistryBases.PyPI, "name": in.Name, "latest": in.Version,
		"versions": vs, "versions_total": len(d.files), "versions_skipped": skipped,
		"discovered_from": r.src.subject(), "attribution": v.feature, "roles": users,
	}
	if o := d.org(); o != "" {
		data["organization"] = o
	}
	return r.writePackage("pypi", norm, in.Name, page, data, v, gaps)
}

// pypiDeclared records the seed-domain addresses of an attributed project's
// metadata: manifest_lists_company_address 5 on the person, and a 4-point
// match to the one role user when there is exactly one (REVIEW.md C11). The
// address is typed by the uploader, so it never confirms a match alone.
func (r *pkgRun) pypiDeclared(d pypiDoc, norm, page string, accounts []int64) error {
	for _, a := range d.p.Info.Addresses() {
		addr, ok := people.NormAddr(a.Email)
		if !ok || !r.seed(addr) {
			continue
		}
		pid, eid, err := r.anchorPerson(addr, a.Name)
		if err != nil {
			return err
		}
		if err := r.addressEvidence(pid, eid, "manifest_lists_company_address", addr, "pypi:"+norm, ptsPkgListedAddress, page); err != nil {
			return err
		}
		if len(accounts) == 1 {
			if err := r.out.Match(pid, accounts[0], "package_metadata_email_is_work_email", addr, mPkgMetadataEmail, page); err != nil {
				return err
			}
		}
	}
	return nil
}

// choosePyPI picks the newest MUNCHER_PKG_VERSIONS releases plus the first
// and the latest. Per release: the sdist (the whole tree), else one pure
// wheel. Yanked files are kept and flagged: yanking often follows a leak.
func (r *pkgRun) choosePyPI(d pypiDoc) (vs []any, skipped map[string]any, gaps []string) {
	skipped = map[string]any{}
	picks := map[string]pypi.File{}
	var rels []registry.Release
	for v, fs := range d.files {
		f, ok := pickPyPIFile(fs)
		if !ok {
			reason := "no files"
			if len(fs) > 0 {
				reason = "only platform wheels or eggs"
			}
			skipped[reason] = pkgInt(skipped[reason]) + 1
			continue
		}
		picks[v] = f
		rels = append(rels, registry.Release{Version: v, Time: f.UploadTime})
	}
	sort.Slice(rels, func(i, j int) bool { return rels[i].Version < rels[j].Version })
	chosen := map[string]bool{}
	for _, rel := range registry.Select(rels, r.versions) {
		chosen[rel.Version] = true
	}
	if _, ok := picks[d.p.Info.Version]; ok {
		chosen[d.p.Info.Version] = true
	}
	times := map[string]time.Time{}
	for v := range chosen {
		times[v] = picks[v].UploadTime
	}
	for _, v := range chainOrder(chosen, times) {
		f := picks[v]
		dl, err := r.pypi.Download(f)
		if err != nil {
			skipped[skipReason(err)] = pkgInt(skipped[skipReason(err)]) + 1
			gaps = append(gaps, "version "+clipKey(v)+" not chosen: "+err.Error())
			continue
		}
		e := map[string]any{
			"version": v, "yanked": f.Yanked,
			"files": []any{map[string]any{"url": dl.URL, "filename": dl.Filename, "digest": dl.Digest, "size": dl.Size, "kind": pyFileKind(f.Filename)}},
		}
		if !f.UploadTime.IsZero() {
			e["time"] = f.UploadTime.Format(time.RFC3339)
		}
		vs = append(vs, e)
	}
	if len(vs) == 0 {
		gaps = append(gaps, "no downloadable release")
	}
	return vs, skipped, gaps
}

// pickPyPIFile prefers an sdist, then a pure-Python wheel. Platform wheels
// hold compiled code and eggs are legacy: both are left out.
func pickPyPIFile(fs []pypi.File) (pypi.File, bool) {
	var wheel *pypi.File
	for i := range fs {
		switch pyFileKind(fs[i].Filename) {
		case "sdist":
			return fs[i], true
		case "wheel":
			if wheel == nil && strings.HasSuffix(strings.ToLower(fs[i].Filename), "-none-any.whl") {
				wheel = &fs[i]
			}
		}
	}
	if wheel != nil {
		return *wheel, true
	}
	return pypi.File{}, false
}

func pyFileKind(filename string) string {
	f := strings.ToLower(filename)
	switch {
	case strings.HasSuffix(f, ".whl"):
		return "wheel"
	case strings.HasSuffix(f, ".egg"), strings.HasSuffix(f, ".exe"), strings.HasSuffix(f, ".msi"),
		strings.HasSuffix(f, ".rpm"), strings.HasSuffix(f, ".dmg"):
		return "binary"
	}
	for _, ext := range []string{".tar.gz", ".tgz", ".zip", ".tar.bz2", ".tar.xz", ".tar"} {
		if strings.HasSuffix(f, ext) {
			return "sdist"
		}
	}
	return "other"
}

// --- manifests at HEAD ---

// privateName is an npm name that publishes to a private registry.
type privateName struct{ name, host string }

// repoManifests is what the manifests at HEAD of one repo say about packages.
type repoManifests struct {
	npm        []manifest.Name // public npm names, deduplicated
	pypi       []manifest.Name
	private    []privateName
	registries []manifest.Host
	gaps       []string
}

// pkgManifestKinds are the manifests that name packages or registries.
var pkgManifestKinds = map[string]bool{
	manifest.KindPackageJSON: true, manifest.KindNpmrc: true, manifest.KindPyproject: true,
	manifest.KindSetupPy: true, manifest.KindSetupCfg: true,
}

// readRepoManifests reads the package manifests at HEAD of a mirror with git
// (nothing is checked out) and resolves which npm names publish privately.
func readRepoManifests(ctx context.Context, e store.Entity) (repoManifests, error) {
	dir := str(e.Data, "mirror_path")
	unlock := lockMirror(dir)
	files, gaps, err := headFiles(ctx, dir, func(p string) bool {
		return manifest.IsManifest(p) && pkgManifestKinds[manifest.Kind(p)]
	})
	unlock()
	if err != nil {
		return repoManifests{}, err
	}
	m := resolveManifests(files)
	m.gaps = append(gaps, m.gaps...)
	return m, nil
}

// headFile is one file read from HEAD.
type headFile struct {
	path string
	data []byte
}

// headFiles reads the HEAD files want accepts, at most maxManifestFiles of
// them and none over manifest.MaxBytes. Each cut is a gap. A repo with no
// HEAD (empty) has no files.
func headFiles(ctx context.Context, dir string, want func(string) bool) ([]headFile, []string, error) {
	if err := gitCmd(ctx, dir, "rev-parse", "--verify", "--quiet", "HEAD^{tree}").Run(); err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		// Exit 1 is a repository without HEAD (empty). Anything else (no git,
		// a missing or broken mirror) must not pass for "no manifests".
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 1 {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("git rev-parse HEAD: %w", err)
	}
	listing, err := gitCmd(ctx, dir, "ls-tree", "-r", "-z", "-l", "--full-tree", "HEAD").Output()
	if err != nil {
		return nil, nil, fmt.Errorf("git ls-tree: %w", err)
	}
	var pick []pkgLsEntry
	var gaps []string
	for _, t := range pkgParseLsTree(listing) {
		switch {
		case !want(t.path):
		case t.size > manifest.MaxBytes:
			gaps = append(gaps, fmt.Sprintf("%s larger than %d bytes, not read", clipKey(t.path), manifest.MaxBytes))
		default:
			pick = append(pick, t)
		}
	}
	if len(pick) > maxManifestFiles {
		gaps = append(gaps, fmt.Sprintf("%d manifests at HEAD, read the first %d", len(pick), maxManifestFiles))
		pick = pick[:maxManifestFiles]
	}
	if len(pick) == 0 {
		return nil, gaps, nil
	}
	files, err := catFiles(ctx, dir, pick)
	return files, gaps, err
}

// catFiles reads blobs through one git cat-file --batch.
func catFiles(ctx context.Context, dir string, want []pkgLsEntry) ([]headFile, error) {
	cmd := gitCmd(ctx, dir, "cat-file", "--batch")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("git cat-file: %w", err)
	}
	go func() {
		w := bufio.NewWriter(stdin)
		for _, t := range want {
			_, _ = w.WriteString(t.oid + "\n")
		}
		_ = w.Flush()
		_ = stdin.Close()
	}()
	var out []headFile
	rerr := pkgReadBatch(bufio.NewReader(stdout), want, manifest.MaxBytes, func(t pkgLsEntry, b []byte) {
		out = append(out, headFile{path: t.path, data: b})
	})
	if rerr != nil {
		_ = cmd.Process.Kill()
	}
	werr := cmd.Wait()
	if rerr != nil {
		return nil, rerr
	}
	if werr != nil {
		return nil, fmt.Errorf("git cat-file: %w", werr)
	}
	return out, nil
}

// pkgLsEntry is one regular file of a `git ls-tree -r -z -l` listing.
type pkgLsEntry struct {
	path string
	oid  string
	size int64
}

// pkgParseLsTree reads `git ls-tree -r -z -l` output. Paths come from an
// untrusted repository: they are kept as bytes, never used as file system
// paths here. Only regular files are kept (no symlinks, no submodules), and
// any record of an unexpected shape is dropped.
func pkgParseLsTree(b []byte) []pkgLsEntry {
	var out []pkgLsEntry
	for _, rec := range bytes.Split(b, []byte{0}) {
		meta, p, ok := bytes.Cut(rec, []byte{'\t'})
		if !ok || len(p) == 0 {
			continue
		}
		f := strings.Fields(string(meta))
		if len(f) != 4 || f[1] != "blob" || (f[0] != "100644" && f[0] != "100755") || !isOID(f[2]) {
			continue
		}
		n, err := strconv.ParseInt(f[3], 10, 64)
		if err != nil || n < 0 {
			continue
		}
		out = append(out, pkgLsEntry{path: string(p), oid: f[2], size: n})
	}
	return out
}

// isOID accepts a SHA-1 or SHA-256 object id in lower-case hex.
func isOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'f') {
			return false
		}
	}
	return true
}

// readBatch reads `git cat-file --batch` answers for want, in order. A blob
// over max is skipped (its bytes are read and dropped). A header that does
// not answer the object asked for is an error: the stream is out of step.
func pkgReadBatch(r *bufio.Reader, want []pkgLsEntry, max int64, fn func(pkgLsEntry, []byte)) error {
	for _, t := range want {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return fmt.Errorf("git cat-file: %w", err)
		}
		f := strings.Fields(hdr)
		if len(f) == 2 && f[0] == t.oid && f[1] == "missing" {
			continue
		}
		if len(f) != 3 || f[0] != t.oid || f[1] != "blob" {
			return fmt.Errorf("git cat-file: unexpected answer for %s", t.oid)
		}
		n, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("git cat-file: bad size for %s", t.oid)
		}
		if n > max {
			if _, err := io.CopyN(io.Discard, r, n+1); err != nil {
				return fmt.Errorf("git cat-file: %w", err)
			}
			continue
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return fmt.Errorf("git cat-file: %w", err)
		}
		if nl, err := r.ReadByte(); err != nil || nl != '\n' {
			return fmt.Errorf("git cat-file: missing record end for %s", t.oid)
		}
		fn(t, buf)
	}
	return nil
}

// resolveManifests parses the files and splits the npm names into public
// ones and ones that publish to a private registry: publishConfig.registry,
// an .npmrc scope mapping anywhere in the repo, or a default registry set by
// an .npmrc in the name's directory or above it. Guessing private is the
// safe side: such a name is only ever a lead.
func resolveManifests(files []headFile) repoManifests {
	var m repoManifests
	type parsed struct {
		path string
		res  manifest.Result
	}
	var ps []parsed
	scopeHost := map[string]string{}
	dirHost := map[string]string{}
	regSeen := map[string]bool{}
	for _, f := range files {
		res := manifest.Parse(f.path, f.data)
		ps = append(ps, parsed{f.path, res})
		for _, g := range res.Gaps {
			m.gaps = append(m.gaps, clipKey(f.path)+": "+g)
		}
		for _, h := range res.PrivateRegistries {
			if k := h.Kind + "\x00" + h.Host; !regSeen[k] {
				regSeen[k] = true
				m.registries = append(m.registries, h)
			}
			switch {
			case h.Kind == "npm" && h.Scope != "":
				scopeHost[h.Scope] = h.Host
			case h.Kind == "npm" && h.Field == ".npmrc registry":
				dirHost[path.Dir(f.path)] = h.Host
			}
		}
	}
	seen := map[string]bool{}
	for _, p := range ps {
		for _, n := range p.res.NPM {
			host := n.Registry
			if host == "" {
				host = scopeHost[npmScope(n.Name)]
			}
			if host == "" {
				host = dirRegistry(dirHost, path.Dir(p.path))
			}
			k := "n\x00" + n.Name
			if seen[k] {
				continue
			}
			seen[k] = true
			if host != "" {
				m.private = append(m.private, privateName{n.Name, host})
				continue
			}
			m.npm = append(m.npm, n)
		}
		for _, n := range p.res.PyPI {
			if k := "y\x00" + n.Name; !seen[k] {
				seen[k] = true
				m.pypi = append(m.pypi, n)
			}
		}
	}
	return m
}

// dirRegistry finds a default registry set for dir or a parent directory.
func dirRegistry(dirHost map[string]string, dir string) string {
	for {
		if h, ok := dirHost[dir]; ok {
			return h
		}
		if dir == "." || dir == "/" || dir == "" {
			return ""
		}
		dir = path.Dir(dir)
	}
}

// recordManifest stores the public names on the repo (the attribution rule
// checks a package's repository link against them) and writes the private
// registries of one kind as leads. No request goes to a private registry.
func (r *pkgRun) recordManifest(m repoManifests, kind string) error {
	e := r.src.entity
	names := map[string]any{}
	switch kind {
	case "npm":
		for _, n := range m.npm {
			names["npm:"+n.Name] = true
		}
	case "pypi":
		for _, n := range m.pypi {
			names["pypi:"+n.Name] = true
		}
	}
	regs := map[string]any{}
	for _, h := range m.registries {
		if h.Kind != kind {
			continue
		}
		regs[h.Host] = h.Kind
		r.out.Gap(kind+" registry "+clipKey(h.Host)+" (from "+r.src.subject()+", "+h.Field+")", privateRegistryLead)
	}
	data := map[string]any{}
	if len(names) > 0 {
		data["package_names"] = names
	}
	if len(regs) > 0 {
		data["private_registries"] = regs
	}
	if len(data) == 0 {
		return nil
	}
	_, err := r.out.Entity(e.Kind, e.Platform, e.Key, "", data)
	return err
}

// sortedNames returns the keys of a package list in order.
func sortedNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// scopeFirst puts the scope's own packages before the others a user scope
// listing also holds, so caps cut the others first.
func scopeFirst(names []string, scope string) []string {
	var own, other []string
	for _, n := range names {
		if npmScope(n) == scope {
			own = append(own, n)
		} else {
			other = append(other, n)
		}
	}
	return append(own, other...)
}
