package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

var reQID = regexp.MustCompile(`^Q\d+$`) // an unlabeled item id, not an alias

// Wikidata looks up the organization whose official website (P856) is a seed
// domain and reads its social account properties and alternative names.
type Wikidata struct {
	Endpoint string // tests override
}

func (Wikidata) Name() string { return "wikidata" }

func (Wikidata) Accepts(_ *engine.Env, e store.Entity) bool { return e.Kind == KDomain && isSeed(e) }

// Wikidata property -> (entity kind, platform).
var wdProps = []struct{ prop, kind, platform string }{
	{"P4264", KSocial, "linkedin"},
	{"P2002", KSocial, "x"},
	{"P2013", KSocial, "facebook"},
	{"P2003", KSocial, "instagram"},
	{"P2397", KSocial, "youtube"},
	{"P4033", KSocial, "mastodon"},
	{"P2037", KOrg, "github"},
}

func wikidataQuery(domain string) string {
	var sites []string
	for _, s := range []string{"https://", "https://www.", "http://", "http://www."} {
		sites = append(sites, "<"+s+domain+">", "<"+s+domain+"/>")
	}
	var sel, opt strings.Builder
	for _, p := range wdProps {
		v := "?" + strings.ToLower(p.prop)
		sel.WriteString(" (GROUP_CONCAT(DISTINCT " + v + `;separator="|") AS ` + v + "s)")
		opt.WriteString(" OPTIONAL { ?item wdt:" + p.prop + " " + v + " . }\n")
	}
	return `SELECT ?item ?itemLabel (GROUP_CONCAT(DISTINCT ?alias;separator="|") AS ?aliases)` + sel.String() + ` WHERE {
 VALUES ?site { ` + strings.Join(sites, " ") + ` }
 ?item wdt:P856 ?site .
` + opt.String() + ` OPTIONAL { ?item skos:altLabel ?alias . FILTER(LANG(?alias) = "en") }
 SERVICE wikibase:label { bd:serviceParam wikibase:language "en". }
} GROUP BY ?item ?itemLabel LIMIT 10`
}

func (w Wikidata) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	ep := w.Endpoint
	if ep == "" {
		ep = "https://query.wikidata.org/sparql"
	}
	u := ep + "?format=json&query=" + url.QueryEscape(wikidataQuery(e.Key))
	r, err := env.HTTP.Get(ctx, u, map[string]string{"Accept": "application/sparql-results+json"})
	if err != nil {
		return err
	}
	if r.Status != 200 {
		return fmt.Errorf("wikidata HTTP %d", r.Status)
	}
	var res struct {
		Results struct {
			Bindings []map[string]struct {
				Value string `json:"value"`
			} `json:"bindings"`
		} `json:"results"`
	}
	if err := json.Unmarshal(r.Body, &res); err != nil {
		return err
	}
	co, _ := company(env)
	for _, b := range res.Results.Bindings {
		item := b["item"].Value
		label := b["itemLabel"].Value
		if co.ID != 0 {
			_ = out.Evidence(co.ID, "wikidata_item", item, 0, item)
		}
		for _, p := range wdProps {
			for _, h := range strings.Split(b[strings.ToLower(p.prop)+"s"].Value, "|") {
				if h = strings.TrimSpace(h); h == "" {
					continue
				}
				h = strings.ToLower(strings.TrimPrefix(h, "@"))
				id, err := out.Entity(p.kind, p.platform, h, h, nil)
				if err != nil {
					return err
				}
				if err := out.Evidence(id, "wikidata_official_account", item+" "+p.prop, PtsWikidata, item); err != nil {
					return err
				}
			}
		}
		for _, a := range append([]string{label}, strings.Split(b["aliases"].Value, "|")...) {
			if a = strings.TrimSpace(a); a == "" || reQID.MatchString(a) {
				continue
			}
			id, err := out.Entity(KVariant, "", strings.ToLower(a), a, map[string]any{"source": "wikidata", "weak": len(a) < 5})
			if err != nil {
				return err
			}
			if co.ID != 0 {
				_ = out.Edge(co.ID, id, "variant")
			}
		}
	}
	return nil
}
