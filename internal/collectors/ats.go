package collectors

import (
	"context"
	"encoding/json"
	"html"
	"regexp"
	"sort"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// ATS probes the public job-board APIs of Greenhouse, Lever and Ashby with slugs
// derived from the company name and domains. Postings reveal the tech stack and
// sometimes internal hostnames, which later stages use as company indicators.
type ATS struct {
	Greenhouse, Lever, Ashby string // base URLs, tests override
}

func (ATS) Name() string { return "ats" }

func (ATS) Accepts(_ *engine.Env, e store.Entity) bool { return e.Kind == KCompany }

// TechTerms are stack keywords worth recording from job ads.
var TechTerms = []string{
	"aws", "azure", "gcp", "google cloud", "kubernetes", "k8s", "terraform", "ansible", "docker", "jenkins",
	"gitlab", "github actions", "bitbucket", "azure devops", "circleci", "argocd", "helm", "vault", "okta",
	"entra", "active directory", "salesforce", "snowflake", "databricks", "kafka", "postgres", "mysql",
	"mongodb", "redis", "elasticsearch", "splunk", "datadog", "sentry", "jira", "confluence", "servicenow",
	"python", "golang", "java", "kotlin", "c#", ".net", "node.js", "typescript", "react", "ruby", "php",
	"rust", "scala", "swift", "sap", "oracle", "workday", "openai", "langchain", "pytorch", "tensorflow",
}

var reTag = regexp.MustCompile(`<[^>]+>`)

type posting struct {
	Title, Dept, Text string
}

func (a ATS) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	gh, lv, ab := a.Greenhouse, a.Lever, a.Ashby
	if gh == "" {
		gh = "https://boards-api.greenhouse.io"
	}
	if lv == "" {
		lv = "https://api.lever.co"
	}
	if ab == "" {
		ab = "https://api.ashbyhq.com"
	}
	slugs := map[string]bool{}
	for _, v := range names.CompanyVariants(env.Run.Config.Company, env.Run.Config.SeedDomains()) {
		if v.Slug {
			slugs[strings.ReplaceAll(v.Value, " ", "")] = true
		}
	}
	for slug := range slugs {
		boards := []struct {
			platform, url string
			parse         func([]byte) []posting
		}{
			{"greenhouse", gh + "/v1/boards/" + slug + "/jobs?content=true", parseGreenhouse},
			{"lever", lv + "/v0/postings/" + slug + "?mode=json", parseLever},
			{"ashby", ab + "/posting-api/job-board/" + slug, parseAshby},
		}
		for _, b := range boards {
			r, err := env.HTTP.Get(ctx, b.url, map[string]string{"Accept": "application/json"})
			if err != nil {
				out.Gap("ats:"+b.platform+":"+slug, err.Error())
				continue
			}
			if r.Status != 200 {
				continue
			}
			posts := b.parse(r.Body)
			if len(posts) == 0 {
				continue
			}
			if err := recordBoard(env, out, b.platform, slug, r.URL, posts); err != nil {
				return err
			}
		}
	}
	return nil
}

func recordBoard(env *engine.Env, out *engine.Out, platform, slug, src string, posts []posting) error {
	var all strings.Builder
	var titles []string
	depts := map[string]bool{}
	for _, p := range posts {
		titles = append(titles, p.Title)
		if p.Dept != "" {
			depts[p.Dept] = true
		}
		all.WriteString(strings.ToLower(p.Text))
		all.WriteByte('\n')
	}
	text := all.String()
	var tech []string
	for _, t := range TechTerms {
		if strings.Contains(text, t) {
			tech = append(tech, t)
		}
	}
	hosts := map[string]bool{}
	for _, m := range reURL.FindAllString(text, -1) {
		if h := names.Host(m); env.Run.Config.IsSeedDomain(h) {
			hosts[h] = true
		}
	}
	if len(titles) > 50 {
		titles = titles[:50]
	}
	data := map[string]any{
		"postings": len(posts), "titles": titles, "departments": sortedKeys(depts), "tech": tech, "hosts": sortedKeys(hosts),
	}
	id, err := out.Entity(KJobBoard, platform, slug, platform+"/"+slug, data)
	if err != nil {
		return err
	}
	if err := out.Edge(out.Parent().ID, id, "job_board"); err != nil {
		return err
	}
	// A guessed slug can belong to a different company with the same name.
	for _, d := range env.Run.Config.SeedDomains() {
		if strings.Contains(text, d) {
			return out.Evidence(id, "postings_mention_domain", d, PtsMentionsDomain, src)
		}
	}
	if env.Run.Config.Company != "" && strings.Contains(text, names.Fold(env.Run.Config.Company)) {
		return out.Evidence(id, "postings_mention_company", env.Run.Config.Company, PtsNameExact, src)
	}
	return out.Evidence(id, "slug_guess_only", slug, 0, src)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func clean(s string) string { return reTag.ReplaceAllString(html.UnescapeString(s), " ") }

func parseGreenhouse(b []byte) []posting {
	var r struct {
		Jobs []struct {
			Title       string `json:"title"`
			Content     string `json:"content"`
			Departments []struct {
				Name string `json:"name"`
			} `json:"departments"`
		} `json:"jobs"`
	}
	if json.Unmarshal(b, &r) != nil {
		return nil
	}
	var out []posting
	for _, j := range r.Jobs {
		p := posting{Title: j.Title, Text: j.Title + " " + clean(j.Content)}
		if len(j.Departments) > 0 {
			p.Dept = j.Departments[0].Name
		}
		out = append(out, p)
	}
	return out
}

func parseLever(b []byte) []posting {
	var r []struct {
		Text       string `json:"text"`
		Desc       string `json:"descriptionPlain"`
		Additional string `json:"additionalPlain"`
		Categories struct {
			Team string `json:"team"`
		} `json:"categories"`
	}
	if json.Unmarshal(b, &r) != nil {
		return nil
	}
	var out []posting
	for _, j := range r {
		out = append(out, posting{Title: j.Text, Dept: j.Categories.Team, Text: j.Text + " " + j.Desc + " " + j.Additional})
	}
	return out
}

func parseAshby(b []byte) []posting {
	var r struct {
		Jobs []struct {
			Title       string `json:"title"`
			Department  string `json:"department"`
			Description string `json:"descriptionPlain"`
		} `json:"jobs"`
	}
	if json.Unmarshal(b, &r) != nil {
		return nil
	}
	var out []posting
	for _, j := range r.Jobs {
		out = append(out, posting{Title: j.Title, Dept: j.Department, Text: j.Title + " " + j.Description})
	}
	return out
}
