// Package collectors holds the deterministic collectors. Each one expands a single
// entity kind and records every attribution signal as evidence with points on the
// shared scale (>=8 confirmed, >=5 probable, >=2 possible).
package collectors

import (
	"context"
	"slices"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Entity kinds.
const (
	KCompany  = "company"
	KDomain   = "domain"
	KHost     = "host"
	KVariant  = "name_variant"
	KSocial   = "social"
	KOrg      = "org"
	KAccount  = "account"
	KEmail    = "email"
	KRepo     = "repo"
	KJobBoard = "job_board"
)

// Points for the footprint stage.
const (
	PtsOperator       = 10 // operator said so
	PtsLinkedFromSite = 8  // the company's own website links to it
	PtsVerifiedDomain = 8  // GitHub verified-domain badge on a seed domain
	PtsWikidata       = 6
	PtsDomainMatch    = 5 // unverified blog/email on a seed domain
	PtsOrgMember      = 5
	PtsNameExact      = 2
	PtsNamePartial    = 1
	PtsLoginExact     = 1
	PtsMentionsDomain = 5
	PtsVerifiedOther  = -3 // verified, but for a domain that is not ours
)

// extra holds the collectors that register themselves from their own file.
var extra []engine.Collector

// register adds collectors to All. Call it from an init function in the file
// that defines them, so a new source never has to edit the list below.
func register(cs ...engine.Collector) { extra = append(extra, cs...) }

// All returns every collector: the core ones in pipeline order, then the
// registered ones sorted by name so the order never depends on file names.
func All() []engine.Collector {
	core := []engine.Collector{
		Variants{},
		Homepage{},
		Wikidata{},
		CrtSh{},
		GHOrgSearch{},
		GHOwnerProfile{},
		GHOwnerRepos{},
		ATS{},
		GHContributors{},
		GitAuthors{},
		Hoardd{},
		Hunter{},
		LinkedInSERP{},
		GHUserProfile{},
		GHCommitEmail{},
		Gravatar{},
		GHNameSearch{},
		OtherForges{},
		GHAccountRepos{},
		CodeMirror{},
		Scanner{Tool: "gitleaks"},
		Scanner{Tool: "trufflehog"},
		GHCodeSearch{},
	}
	more := slices.Clone(extra)
	slices.SortFunc(more, func(a, b engine.Collector) int { return strings.Compare(a.Name(), b.Name()) })
	return append(core, more...)
}

// Finalizers returns the graph-wide derivation steps, run when a round is idle.
func Finalizers() []engine.Finalizer {
	return []engine.Finalizer{EmailFormat, OrgPromotion, SharedRepoLinks, ResolveIdentities}
}

func isSeed(e store.Entity) bool { b, _ := e.Data["seed"].(bool); return b }

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func boolean(m map[string]any, k string) bool { b, _ := m[k].(bool); return b }

// company returns the company entity (there is exactly one per run).
func company(env *engine.Env) (store.Entity, bool) {
	es, err := env.Store.Entities(KCompany)
	if err != nil || len(es) == 0 {
		return store.Entity{}, false
	}
	return es[0], true
}

// Variants expands the company into search variants.
type Variants struct{}

func (Variants) Name() string { return "variants" }

func (Variants) Accepts(_ *engine.Env, e store.Entity) bool { return e.Kind == KCompany }

func (Variants) Run(_ context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	for _, v := range names.CompanyVariants(env.Run.Config.Company, env.Run.Config.SeedDomains()) {
		id, err := out.Entity(KVariant, "", v.Value, v.Value, map[string]any{"source": v.Source, "weak": v.Weak, "slug": v.Slug})
		if err != nil {
			return err
		}
		if err := out.Edge(e.ID, id, "variant"); err != nil {
			return err
		}
	}
	return nil
}

// orgKey normalizes a code-platform owner handle.
func orgKey(h string) string { return strings.ToLower(strings.TrimSpace(h)) }
