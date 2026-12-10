package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/keys"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Hunter runs a Hunter.io domain search: email format pattern plus named
// addresses with positions. Credit use is capped by MUNCHER_HUNTER_MAX_REQUESTS
// (default 1 request, 10 results, which fits the free plan).
type Hunter struct{ Base string }

func (Hunter) Name() string { return "hunter" }

func (Hunter) Accepts(_ *engine.Env, e store.Entity) bool { return e.Kind == KDomain && isSeed(e) }

func (h Hunter) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	key := keys.Get("HUNTERIO_API_KEY")
	if key == "" {
		return fmt.Errorf("%w: HUNTERIO_API_KEY not set (env, ~/.config/secretmuncher/keys.env or ~/.config/hunter-io/.env)", engine.ErrNotConfigured)
	}
	base := h.Base
	if base == "" {
		base = "https://api.hunter.io"
	}
	maxReq := 1
	if v, err := strconv.Atoi(keys.Get("MUNCHER_HUNTER_MAX_REQUESTS")); err == nil && v > 0 {
		maxReq = v
	}
	const per = 10
	for i := 0; i < maxReq; i++ {
		u := fmt.Sprintf("%s/v2/domain-search?domain=%s&limit=%d&offset=%d", base, url.QueryEscape(e.Key), per, i*per)
		r, err := env.HTTP.Get(ctx, u, map[string]string{"X-API-KEY": key})
		if err != nil {
			return err
		}
		switch {
		case r.Status == 401:
			return fmt.Errorf("%w: Hunter rejected the API key (HTTP 401)", engine.ErrNotConfigured)
		case r.Status != 200:
			return fmt.Errorf("hunter HTTP %d: %.200s", r.Status, r.Body) // retried next run (quota, outage)
		}
		var res struct {
			Data struct {
				Pattern string `json:"pattern"`
				Emails  []struct {
					Value      string `json:"value"`
					Type       string `json:"type"`
					Confidence int    `json:"confidence"`
					FirstName  string `json:"first_name"`
					LastName   string `json:"last_name"`
					Position   string `json:"position"`
					Department string `json:"department"`
					LinkedIn   string `json:"linkedin"`
					Twitter    string `json:"twitter"`
				} `json:"emails"`
			} `json:"data"`
			Meta struct {
				Results int `json:"results"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(r.Body, &res); err != nil {
			return err
		}
		src := r.URL
		if res.Data.Pattern != "" {
			_ = env.Store.SetMeta("hunter_pattern", res.Data.Pattern)
			if co, ok := company(env); ok {
				_ = out.Evidence(co.ID, "hunter_email_pattern", res.Data.Pattern, 0, src)
			}
		}
		for _, m := range res.Data.Emails {
			n, ok := people.ParseName(m.FirstName + " " + m.LastName)
			if m.Type == "generic" || !ok || people.IsRoleAddress(m.Value) {
				if _, err := linkEmail(out, 0, m.Value, map[string]any{"role_address": true}); err != nil {
					return err
				}
				continue
			}
			pid, err := upsertPerson(out, n, m.Position, "")
			if err != nil {
				return err
			}
			if _, err := linkEmail(out, pid, m.Value, map[string]any{"hunter_confidence": m.Confidence}); err != nil {
				return err
			}
			if err := out.Evidence(pid, "record_company_email", m.Value, PtsRecordCompanyEmail, src); err != nil {
				return err
			}
			if m.LinkedIn != "" {
				slug := linkedinSlug(m.LinkedIn)
				if slug == "" {
					slug = m.LinkedIn
				}
				if _, err := linkAccount(out, pid, "linkedin", slug, "profile"); err != nil {
					return err
				}
			}
			if m.Twitter != "" {
				if _, err := linkAccount(out, pid, "x", m.Twitter, "profile"); err != nil {
					return err
				}
			}
		}
		if (i+1)*per >= res.Meta.Results {
			return nil
		}
	}
	out.Gap("hunter:"+e.Key, fmt.Sprintf("stopped after %d request(s); raise MUNCHER_HUNTER_MAX_REQUESTS for more", maxReq))
	return nil
}
