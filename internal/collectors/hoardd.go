package collectors

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/keys"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Hoardd queries the hoardd LinkedIn index for records with an email on a
// seed domain. Only work-relevant fields
// are kept: name, title, location, work email, LinkedIn/X/GitHub handles.
type Hoardd struct{}

func (Hoardd) Name() string { return "hoardd" }

func (Hoardd) Accepts(_ *engine.Env, e store.Entity) bool { return e.Kind == KDomain && isSeed(e) }

func hoarddClient() string {
	if v := keys.Get("HOARDD_CLIENT"); v != "" {
		return v
	}
	if p, err := exec.LookPath("hoardd-client"); err == nil {
		return p
	}
	gopath := os.Getenv("GOPATH")
	if gopath == "" {
		home, _ := os.UserHomeDir()
		gopath = filepath.Join(home, "go")
	}
	p := filepath.Join(gopath, "bin", "hoardd-client")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

func hoarddConfig(client string) string {
	home, _ := os.UserHomeDir()
	for _, c := range []string{
		keys.Get("HOARDD_CONFIG"),
		filepath.Join(home, ".config", "hoardd-client", "config.yml"),
		filepath.Join(filepath.Dir(client), "config.yml"),
	} {
		if c != "" {
			if _, err := os.Stat(c); err == nil {
				return c
			}
		}
	}
	return ""
}

func (Hoardd) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	client := hoarddClient()
	if client == "" {
		return fmt.Errorf("%w: hoardd-client not found (go install github.com/hoardd/hoardd-client@latest, or set HOARDD_CLIENT)", engine.ErrNotConfigured)
	}
	cfg := hoarddConfig(client)
	if cfg == "" {
		return fmt.Errorf("%w: hoardd config.yml not found (save it to ~/.config/hoardd-client/config.yml or set HOARDD_CONFIG)", engine.ErrNotConfigured)
	}
	limit := keys.Get("MUNCHER_HOARDD_LIMIT")
	if limit == "" {
		limit = "5000"
	}
	work := filepath.Join(env.Run.Path, "work")
	if err := os.MkdirAll(work, 0o750); err != nil {
		return err
	}
	jsonl := filepath.Join(work, "hoardd_"+e.Key+".jsonl")
	junk := filepath.Join(work, ".hoardd_"+e.Key+".csv")
	_ = os.Remove(jsonl)
	dsl, _ := json.Marshal(map[string]any{"query_string": map[string]any{
		"query": fmt.Sprintf(`_index:"leak_linked*" AND email:"%s"`, e.Key),
	}})
	cctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, client, "-c", cfg, "-i", "leak_linked*", "-q", string(dsl),
		"--json-file", jsonl, "--csv-file", junk, "--limit", limit)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	_ = os.Remove(junk)
	f, err := os.Open(jsonl)
	if err != nil {
		if runErr != nil {
			return fmt.Errorf("hoardd-client: %v: %s", runErr, strings.TrimSpace(stderr.String()))
		}
		return nil // no hits
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4<<20), 4<<20)
	n, kept := 0, 0
	for sc.Scan() {
		var rec map[string]any
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		n++
		ok, err := emitHoardd(env, out, e.Key, rec, "hoardd:"+e.Key)
		if err != nil {
			return err
		}
		if ok {
			kept++
		}
	}
	if runErr != nil {
		out.Gap("domain:"+e.Key, fmt.Sprintf("hoardd-client failed after %d records (results incomplete): %v: %.200s", n, runErr, strings.TrimSpace(stderr.String())))
	}
	if lim, _ := strconv.Atoi(limit); lim > 0 && n >= lim {
		out.Gap("domain:"+e.Key, "hoardd hit --limit "+limit+"; raise MUNCHER_HOARDD_LIMIT")
	}
	env.Log.Info("hoardd", "domain", e.Key, "records", n, "kept", kept)
	return nil
}

func strList(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func first(rec map[string]any, ks ...string) string {
	for _, k := range ks {
		for _, v := range strList(rec[k]) {
			if v = strings.TrimSpace(v); v != "" {
				return v
			}
		}
	}
	return ""
}

func emitHoardd(env *engine.Env, out *engine.Out, domain string, rec map[string]any, src string) (bool, error) {
	var addrs []string
	for _, a := range strList(rec["email"]) {
		a = strings.ToLower(strings.TrimSpace(a))
		// hoardd's email:"x" is a tokenized match: keep exact @domain only.
		if strings.HasSuffix(a, "@"+domain) || names.Registrable(names.Host(a)) == domain {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return false, nil
	}
	full := first(rec, "full_name")
	if full == "" {
		full = strings.TrimSpace(first(rec, "first_name") + " " + first(rec, "last_name"))
	}
	n, ok := people.ParseName(full)
	if !ok {
		return false, nil
	}
	pid, err := upsertPerson(out, n, first(rec, "job_title"), first(rec, "location", "location_name"))
	if err != nil {
		return false, err
	}
	for _, a := range addrs {
		if _, err := linkEmail(out, pid, a, nil); err != nil {
			return false, err
		}
		if err := out.Evidence(pid, "record_company_email", a, PtsRecordCompanyEmail, src); err != nil {
			return false, err
		}
	}
	if co := first(rec, "linkedin_company_name", "job_company_name"); co != "" && env.Run.Config.Company != "" {
		if _, partial := names.Similar(co, env.Run.Config.Company); partial {
			err = out.Evidence(pid, "record_employer_matches", co, PtsRecordCompanyName, src)
		} else {
			err = out.Evidence(pid, "record_employer_differs", co, PtsRecordOtherCompany, src)
		}
		if err != nil {
			return false, err
		}
	}
	if li := first(rec, "linkedin_username"); li != "" {
		if _, err := linkAccount(out, pid, "linkedin", li, "profile"); err != nil {
			return false, err
		}
	}
	tw := first(rec, "twitter_username")
	if tw == "" {
		if u := first(rec, "twitter_url"); u != "" {
			if l, ok := ClassifyLink(u); ok && l.Platform == "x" {
				tw = l.Handle
			}
		}
	}
	if tw != "" {
		if _, err := linkAccount(out, pid, "x", tw, "profile"); err != nil {
			return false, err
		}
	}
	gh := first(rec, "github_username")
	if gh == "" {
		if u := first(rec, "github_url"); u != "" {
			if l, ok := ClassifyLink(u); ok && l.Platform == "github" {
				gh = l.Handle
			}
		}
	}
	if gh != "" {
		aid, err := linkAccount(out, pid, "github", gh, "claims")
		if err != nil {
			return false, err
		}
		if err := out.Evidence(aid, "named_in_person_record", n.Key(), PtsLinkedAccount, src); err != nil {
			return false, err
		}
	}
	return true, nil
}
