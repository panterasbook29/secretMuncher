package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// CrtSh pulls hostnames for each seed domain from certificate transparency logs.
// Hosts that look like code forges or CI are tagged so later stages can probe them.
type CrtSh struct {
	Endpoint string
}

func (CrtSh) Name() string { return "crtsh" }

func (CrtSh) Accepts(_ *engine.Env, e store.Entity) bool { return e.Kind == KDomain && isSeed(e) }

// ForgeLike matches hostnames that commonly run source control, CI or artifact stores.
var ForgeLike = regexp.MustCompile(`(?i)(^|[.-])(git|gitlab|github|gitea|forgejo|gogs|code|scm|svn|hg|bitbucket|stash|repo|repos|jenkins|ci|cd|build|builds|drone|teamcity|bamboo|argo|argocd|sonar|sonarqube|artifactory|nexus|registry|harbor|packages|pkg|npm|pypi|maven|devops)([.-]|$)`)

func (c CrtSh) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	ep := c.Endpoint
	if ep == "" {
		ep = "https://crt.sh/"
	}
	// crt.sh is slow and often returns 502/503: give it a longer leash than the default.
	r, err := env.HTTP.Get(ctx, ep+"?q=%25."+e.Key+"&output=json", nil)
	if err != nil {
		return err
	}
	if r.Status != 200 {
		return fmt.Errorf("crt.sh HTTP %d", r.Status)
	}
	if r.Truncated {
		// Too many certificates: retry with expired ones excluded.
		if r, err = env.HTTP.Get(ctx, ep+"?q=%25."+e.Key+"&output=json&exclude=expired", nil); err != nil {
			return err
		}
		if r.Status != 200 {
			return fmt.Errorf("crt.sh HTTP %d", r.Status)
		}
		out.Gap("domain:"+e.Key, "crt.sh result too large; only unexpired certificates were read")
		if r.Truncated {
			out.Gap("domain:"+e.Key, "crt.sh result too large even without expired certificates; hostnames not collected")
			return nil
		}
	}
	var rows []struct {
		NameValue string `json:"name_value"`
		NotAfter  string `json:"not_after"`
	}
	if err := json.Unmarshal(r.Body, &rows); err != nil {
		return fmt.Errorf("crt.sh JSON: %w", err)
	}
	hosts := map[string]string{} // host -> latest not_after
	for _, row := range rows {
		for _, h := range strings.Split(row.NameValue, "\n") {
			h = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(h), "*."))
			if h == "" || strings.ContainsAny(h, " @*") || !(h == e.Key || strings.HasSuffix(h, "."+e.Key)) {
				continue
			}
			if row.NotAfter > hosts[h] {
				hosts[h] = row.NotAfter
			}
		}
	}
	nowStr := time.Now().UTC().Format("2006-01-02T15:04:05")
	for h, notAfter := range hosts {
		data := map[string]any{"cert_not_after": notAfter, "cert_current": notAfter >= nowStr}
		if ForgeLike.MatchString(strings.TrimSuffix(h, "."+e.Key)) {
			data["forge_like"] = true
		}
		id, err := out.Entity(KHost, "dns", h, h, data)
		if err != nil {
			return err
		}
		if err := out.Evidence(id, "ct_log", e.Key, 0, r.URL); err != nil {
			return err
		}
	}
	env.Log.Info("crt.sh", "domain", e.Key, "hosts", len(hosts))
	return nil
}
