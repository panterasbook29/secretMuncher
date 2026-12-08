package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/keys"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// SERPResult is one web search result.
type SERPResult struct {
	URL, Title, Snippet string
}

// SERP is a web search backend.
type SERP interface {
	Name() string
	Search(ctx context.Context, env *engine.Env, q string, page int) ([]SERPResult, error)
}

// SearXNG is a self-hosted meta-search instance (needs `json` in search.formats).
type SearXNG struct{ Base string }

func (s SearXNG) Name() string { return "searxng" }

func (s SearXNG) Search(ctx context.Context, env *engine.Env, q string, page int) ([]SERPResult, error) {
	u := strings.TrimRight(s.Base, "/") + "/search?format=json&language=en&q=" + url.QueryEscape(q) + "&pageno=" + strconv.Itoa(page)
	r, err := env.HTTP.Get(ctx, u, map[string]string{"Accept": "application/json"})
	if err != nil {
		return nil, err
	}
	if r.Status != 200 {
		return nil, fmt.Errorf("searxng HTTP %d (is the json format enabled in settings.yml?)", r.Status)
	}
	var res struct {
		Results []struct {
			URL     string `json:"url"`
			Title   string `json:"title"`
			Content string `json:"content"`
		} `json:"results"`
	}
	if err := json.Unmarshal(r.Body, &res); err != nil {
		return nil, err
	}
	out := make([]SERPResult, 0, len(res.Results))
	for _, x := range res.Results {
		out = append(out, SERPResult{x.URL, x.Title, x.Content})
	}
	return out, nil
}

// Brave is the Brave Search API (free monthly credit).
type Brave struct{ Key, Base string }

func (b Brave) Name() string { return "brave" }

func (b Brave) Search(ctx context.Context, env *engine.Env, q string, page int) ([]SERPResult, error) {
	base := b.Base
	if base == "" {
		base = "https://api.search.brave.com"
	}
	u := base + "/res/v1/web/search?count=20&q=" + url.QueryEscape(q) + "&offset=" + strconv.Itoa(page-1)
	r, err := env.HTTP.Get(ctx, u, map[string]string{"Accept": "application/json", "X-Subscription-Token": b.Key})
	if err != nil {
		return nil, err
	}
	if r.Status != 200 {
		return nil, fmt.Errorf("brave HTTP %d", r.Status)
	}
	var res struct {
		Web struct {
			Results []struct {
				URL         string `json:"url"`
				Title       string `json:"title"`
				Description string `json:"description"`
			} `json:"results"`
		} `json:"web"`
	}
	if err := json.Unmarshal(r.Body, &res); err != nil {
		return nil, err
	}
	var out []SERPResult
	for _, x := range res.Web.Results {
		out = append(out, SERPResult{x.URL, x.Title, x.Description})
	}
	return out, nil
}

// SERPFromEnv picks SearXNG (SEARXNG_URL) first, then Brave (BRAVE_API_KEY).
func SERPFromEnv() (SERP, error) {
	if u := keys.Get("SEARXNG_URL"); u != "" {
		return SearXNG{Base: u}, nil
	}
	if k := keys.Get("BRAVE_API_KEY"); k != "" {
		return Brave{Key: k}, nil
	}
	return nil, fmt.Errorf("%w: no search backend (run SearXNG and set SEARXNG_URL, or set BRAVE_API_KEY)", engine.ErrNotConfigured)
}

// LinkedInSERP finds employees from logged-out search results for LinkedIn
// profiles. It never touches linkedin.com itself.
type LinkedInSERP struct {
	Backend SERP // tests inject; nil = from env
}

func (LinkedInSERP) Name() string { return "linkedin_serp" }

func (LinkedInSERP) Accepts(env *engine.Env, e store.Entity) bool {
	return e.Kind == KCompany && env.Run.Config.Company != ""
}

// LinkedInQueries are the dorks run per company. Role-focused queries surface
// technical staff that a bare company query ranks below sales and marketing.
func LinkedInQueries(company string) []string {
	base := `site:linkedin.com/in "` + company + `"`
	return []string{
		base,
		base + ` (engineer OR developer OR devops OR SRE OR architect)`,
		base + ` (data OR security OR cloud OR "IT" OR administrator)`,
	}
}

var reTitleSep = regexp.MustCompile(`\s+[-–—|·]\s+`)

// ParseLinkedInResult extracts name, headline and whether the result ties the
// person to the company.
func ParseLinkedInResult(r SERPResult, company string) (n people.Name, headline string, companyMatch bool, ok bool) {
	parts := reTitleSep.Split(strings.TrimSpace(r.Title), -1)
	var keep []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || strings.EqualFold(p, "linkedin") || strings.HasSuffix(strings.ToLower(p), "| linkedin") {
			continue
		}
		keep = append(keep, strings.TrimSuffix(p, " | LinkedIn"))
	}
	if len(keep) == 0 {
		return n, "", false, false
	}
	n, ok = people.ParseName(keep[0])
	if !ok {
		return n, "", false, false
	}
	if _, isCompany := names.Similar(keep[0], company); isCompany {
		return people.Name{}, "", false, false // the company's own page
	}
	for i, p := range keep[1:] {
		if _, partial := names.Similar(p, company); partial {
			companyMatch = true
		} else if i == 0 {
			headline = p
		}
	}
	if !companyMatch {
		fold := names.Fold(r.Snippet)
		companyMatch = strings.Contains(fold, names.Fold(company))
	}
	return n, headline, companyMatch, true
}

func (l LinkedInSERP) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	backend := l.Backend
	if backend == nil {
		var err error
		if backend, err = SERPFromEnv(); err != nil {
			return err
		}
	}
	pages := 5
	if v, err := strconv.Atoi(keys.Get("MUNCHER_SERP_PAGES")); err == nil && v > 0 {
		pages = v
	}
	company := env.Run.Config.Company
	found, matched := 0, 0
	for _, q := range LinkedInQueries(company) {
		for page := 1; page <= pages; page++ {
			res, err := backend.Search(ctx, env, q, page)
			if err != nil {
				out.Gap("serp:"+q, fmt.Sprintf("page %d: %v", page, err))
				break
			}
			fresh := 0
			for _, r := range res {
				slug := linkedinSlug(r.URL)
				if slug == "" {
					continue
				}
				found++
				n, headline, match, ok := ParseLinkedInResult(r, company)
				if !ok || !match {
					continue
				}
				matched++
				pid, isNew, err := env.Store.UpsertEntity(KPerson, "", n.Key(), n.Full, personData(n, headline, ""), e.Depth+1)
				if err != nil {
					return err
				}
				if isNew {
					fresh++
				}
				if err := out.Evidence(pid, "linkedin_serp_names_company", r.URL, PtsSERPCompany, r.URL); err != nil {
					return err
				}
				if _, err := linkAccount(out, pid, "linkedin", slug, "profile"); err != nil {
					return err
				}
			}
			if len(res) == 0 || fresh == 0 && page > 1 {
				break
			}
		}
	}
	env.Log.Info("linkedin serp", "backend", backend.Name(), "profiles", found, "matched_company", matched)
	return nil
}
