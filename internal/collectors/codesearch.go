package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/store"
	"github.com/panterasbook29/secretMuncher/internal/weblink"
)

// MentionConfigPath matches config and credential file paths: a code-search
// hit in one makes the repo a lead (report), and such paths are recorded
// first (GHCodeSearch).
var MentionConfigPath = regexp.MustCompile(`(?i)\.(tf|tfvars|env|ini|cfg|conf|bru|properties|npmrc|pypirc|netrc|gitconfig|pgpass|htpasswd|s3cfg|kdbx|ovpn|rdp|pem|key|pfx|p12|sql|bak|dump)$|(^|/)\.(env|npmrc|pypirc|netrc|gitconfig|git-credentials|pgpass|s3cfg|dockercfg)|(^|/)(deploy|config|settings|staging|prod|production|secrets?|credentials?|appsettings|application|values|vault|wp-config)[^/]*\.(json|ya?ml|toml|php|py|xml)$|docker-compose|(^|/)\.ssh/|(^|/)id_(rsa|ed25519)`)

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
			src, _ := weblink.GitHubHead(full, p) // no link when the path cannot be escaped safely
			if err := out.Evidence(id, "code_mentions_domain", e.Key+":"+p, 0, src); err != nil {
				return err
			}
		}
	}
	env.Log.Info("code search", "domain", e.Key, "hits", total, "read", read, "repos", len(hits), "requests", res.Requests)
	return nil
}
