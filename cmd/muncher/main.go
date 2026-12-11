// Command muncher is the deterministic collector for secretMuncher.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/report"
	"github.com/panterasbook29/secretMuncher/internal/run"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

func main() {
	var verbose bool
	root := &cobra.Command{
		Use:           "muncher",
		Short:         "Find a company's people, code accounts and repositories from its name and domain",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "debug logging")
	logger := func() *slog.Logger {
		lvl := slog.LevelInfo
		if verbose {
			lvl = slog.LevelDebug
		}
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	}
	root.AddCommand(initCmd(), runCmd(logger), reportCmd(logger), collectorsCmd())
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func initCmd() *cobra.Command {
	var company, out, profile string
	var domains, orgs []string
	var rf roeFlags
	c := &cobra.Command{
		Use:   "init",
		Short: "Create a run directory with seeds",
		Example: `  muncher init -c "Acme Corp" -d acme.com -d acme.io -o runs/acme
  muncher init -c "Acme Corp" -d acme.com --org github:acme-labs -o runs/acme`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if out == "" {
				return fmt.Errorf("--out is required")
			}
			for _, o := range orgs { // validate before anything is written
				if platform, handle, ok := strings.Cut(o, ":"); !ok || platform == "" || handle == "" {
					return fmt.Errorf("--org %q: want platform:handle, e.g. github:acme", o)
				}
			}
			if err := run.CheckProfile(profile); err != nil {
				return err
			}
			cfg := run.Config{Company: company, Domains: domains, Orgs: orgs, Profile: profile}
			if _, err := rf.apply(cmd, &cfg, collectors.All()); err != nil {
				return err
			}
			d, err := run.Create(out, cfg)
			if err != nil {
				return err
			}
			s, err := store.Open(d.DB())
			if err != nil {
				return err
			}
			defer s.Close()
			if err := seed(d, s); err != nil {
				return err
			}
			fmt.Printf("run created: %s\nnext: muncher run %s\n", d.Path, d.Path)
			return nil
		},
	}
	c.Flags().StringVarP(&company, "company", "c", "", "company name")
	c.Flags().StringSliceVarP(&domains, "domain", "d", nil, "company domain (repeatable)")
	c.Flags().StringSliceVar(&orgs, "org", nil, "known code org as platform:handle, e.g. github:acme (repeatable)")
	c.Flags().StringVarP(&out, "out", "o", "", "run directory to create")
	c.Flags().StringVar(&profile, "profile", "", profileHelp)
	rf.register(c)
	return c
}

const profileHelp = `target profile: "training" for companies that publish lab, course and CTF material (lab and course files rank lower); saved in run.json`

// setProfile applies --profile to an existing run and saves it, when given.
func setProfile(cmd *cobra.Command, d *run.Dir, profile string) error {
	if !cmd.Flags().Changed("profile") {
		return nil
	}
	if err := run.CheckProfile(profile); err != nil {
		return err
	}
	if d.Config.Profile == profile {
		return nil
	}
	d.Config.Profile = profile
	return d.Save()
}

// roeFlags are the rules-of-engagement and source switches shared by init and
// run. Every one is saved in run.json, so later runs keep them.
type roeFlags struct {
	active          bool
	roe             string
	enable, disable []string
}

func (f *roeFlags) register(c *cobra.Command) {
	c.Flags().BoolVar(&f.active, "active", false, "rules of engagement allow requests to the company's own hosts (self-hosted forges, exposed .git); saved in run.json, --active=false turns it off")
	c.Flags().StringVar(&f.roe, "roe", "", `rules-of-engagement JSON file (hosts, netblocks, ports, dotgit_all, insecure_tls); validated, its path saved in run.json; --roe "" removes it`)
	c.Flags().StringSliceVar(&f.enable, "enable", nil, "turn a `source` on (repeatable, names from: muncher collectors); saved in run.json")
	c.Flags().StringSliceVar(&f.disable, "disable", nil, "turn a `source` off (repeatable, names from: muncher collectors); saved in run.json")
}

// apply validates the flags the operator set and writes them into cfg. It
// reports whether cfg changed. Nothing is changed when any flag is invalid.
func (f *roeFlags) apply(cmd *cobra.Command, cfg *run.Config, cs []engine.Collector) (bool, error) {
	next := *cfg
	next.Sources = maps.Clone(cfg.Sources)
	changed := false
	if cmd.Flags().Changed("roe") {
		p, err := roePath(f.roe)
		if err != nil {
			return false, err
		}
		changed = changed || p != next.RoE
		next.RoE = p
	}
	if cmd.Flags().Changed("active") {
		changed = changed || f.active != next.Active
		next.Active = f.active
	}
	ch, err := next.SetSources(f.enable, f.disable, knownSources(cs))
	if err != nil {
		return false, err
	}
	*cfg = next
	return changed || ch, nil
}

// roePath loads and validates an RoE file and returns its absolute path, so a
// later run from another directory still finds it. "" removes the RoE.
func roePath(p string) (string, error) {
	if p == "" {
		return "", nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("--roe %s: %w", p, err)
	}
	if _, err := run.LoadRoE(abs); err != nil {
		return "", fmt.Errorf("--roe: %w", err)
	}
	return abs, nil
}

// companyHostGuard is the second line of defense behind the engine's --active
// gate. Without --active it refuses every HTTP request to a host under a seed
// domain. The homepage crawl marks its own requests as allowed. With --active
// it refuses nothing: the self-hosted collectors apply the RoE file themselves.
func companyHostGuard(cfg run.Config) func(host string) error {
	if cfg.Active {
		return nil
	}
	return func(host string) error {
		if cfg.IsSeedDomain(host) {
			return errors.New("one of the company's own hosts (needs --active)")
		}
		return nil
	}
}

// knownSources lists the sources collectors declare, sorted and unique.
func knownSources(cs []engine.Collector) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range cs {
		if src := engine.SourceOf(c); src != "" && !seen[src] {
			seen[src] = true
			out = append(out, src)
		}
	}
	sort.Strings(out)
	return out
}

// loadRoE reads the run's saved RoE file, nil when there is none. It is read
// on every run so edits to the file take effect, and a file that went missing
// or no longer validates stops the run instead of silently widening scope.
func loadRoE(d run.Dir) (*run.RoE, error) {
	if d.Config.RoE == "" {
		return nil, nil
	}
	r, err := run.LoadRoE(d.Config.RoE)
	if err != nil {
		return nil, fmt.Errorf("run.json roe: %w (fix the file or pass --roe to replace it)", err)
	}
	return r, nil
}

func seed(d run.Dir, s *store.Store) error {
	co, _, err := s.UpsertEntity(collectors.KCompany, "", names.Normalize(d.Config.Company)+"|"+strings.Join(d.Config.SeedDomains(), ","),
		d.Config.Company, map[string]any{"seed": true}, 0)
	if err != nil {
		return err
	}
	for _, dom := range d.Config.SeedDomains() {
		id, _, err := s.UpsertEntity(collectors.KDomain, "", dom, dom, map[string]any{"seed": true}, 0)
		if err != nil {
			return err
		}
		if err := s.AddEvidence(store.Evidence{EntityID: id, Collector: "operator", Feature: "operator_seed", Value: dom, Points: collectors.PtsOperator}); err != nil {
			return err
		}
		if err := s.AddEdge(co, id, "domain"); err != nil {
			return err
		}
	}
	for _, o := range d.Config.Orgs {
		platform, handle, ok := strings.Cut(o, ":")
		if !ok || handle == "" {
			return fmt.Errorf("--org %q: want platform:handle", o)
		}
		id, _, err := s.UpsertEntity(collectors.KOrg, strings.ToLower(platform), strings.ToLower(handle), handle, map[string]any{"seed": true}, 0)
		if err != nil {
			return err
		}
		if err := s.AddEvidence(store.Evidence{EntityID: id, Collector: "operator", Feature: "operator_seed", Value: o, Points: collectors.PtsOperator}); err != nil {
			return err
		}
	}
	return nil
}

func runCmd(logger func() *slog.Logger) *cobra.Command {
	var opts engine.Options
	var only []string
	var profile string
	var noXLSX bool
	var rf roeFlags
	c := &cobra.Command{
		Use:   "run <run-dir>",
		Short: "Run collectors until nothing new is found (resumable)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := run.Open(args[0])
			if err != nil {
				return err
			}
			// Validate every flag, and the RoE file the run will use, before
			// run.json is written.
			all := collectors.All()
			changed, err := rf.apply(cmd, &d.Config, all)
			if err != nil {
				return err
			}
			roe, err := loadRoE(d)
			if err != nil {
				return err
			}
			if opts.Only, err = onlySet(only, all); err != nil {
				return err
			}
			if opts.MaxRounds < 1 || opts.Concurrency < 1 || opts.MaxAttempts < 1 || opts.MaxDepth < 0 {
				return fmt.Errorf("--rounds, --concurrency and --max-attempts must be at least 1, --max-depth at least 0")
			}
			if err := setProfile(cmd, &d, profile); err != nil {
				return err
			}
			if changed {
				if err := d.Save(); err != nil {
					return err
				}
			}
			s, err := store.Open(d.DB())
			if err != nil {
				return err
			}
			defer s.Close()
			log := logger()
			log.Info("rules of engagement", "active", d.Config.Active, "roe", d.Config.RoE)
			h := fetch.New(d.Raw())
			h.Guard = companyHostGuard(d.Config)
			tokens := github.TokensFromEnv()
			gh := github.New(h, tokens)
			if !gh.Authenticated() {
				log.Warn("no GitHub token (set GITHUB_TOKENS or log in with gh): 60 requests/hour, search will be thin")
			} else {
				log.Info("github tokens", "count", len(tokens))
			}
			en := &engine.Engine{
				Env:        &engine.Env{Run: d, Store: s, HTTP: h, GitHub: gh, Log: log, RoE: roe},
				Collectors: all,
				Finalizers: collectors.Finalizers(),
				Opts:       opts,
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			defer stop()
			err = en.Run(ctx)
			// Run deletes the previous invocation's engine gaps when it
			// starts, so this one is recorded after it.
			if !gh.Authenticated() {
				if gerr := s.AddGap("engine", "github", "ran without a GitHub token"); gerr != nil && err == nil {
					err = gerr
				}
			}
			if err != nil {
				return err
			}
			// Findings scanned before context capture existed, or whose capture
			// was interrupted, get it now (triage reads it from the database).
			if err := collectors.BackfillCtx(ctx, en.Env); err != nil {
				return err
			}
			rep, err := report.Build(d, s)
			if err != nil {
				return err
			}
			w, err := report.Write(d, rep, report.WriteOptions{NoXLSX: noXLSX})
			if err != nil {
				return err
			}
			fmt.Printf("report: %s\nfindings: %s\n", w.Markdown, w.CSV)
			printWorkbook(os.Stdout, os.Stderr, "workbook: ", w)
			return nil
		},
	}
	c.Flags().IntVar(&opts.MaxRounds, "rounds", 30, "maximum rounds that run jobs (finalizer-only rounds are not counted)")
	c.Flags().IntVar(&opts.MaxDepth, "max-depth", 8, "maximum pivot depth from the seeds")
	c.Flags().IntVar(&opts.Concurrency, "concurrency", 4, "parallel jobs")
	c.Flags().IntVar(&opts.MaxAttempts, "max-attempts", 3, "retry failed jobs on later runs up to this many attempts")
	c.Flags().StringSliceVar(&only, "only", nil, "run only these `collectors` (names from: muncher collectors)")
	c.Flags().StringVar(&profile, "profile", "", profileHelp)
	c.Flags().BoolVar(&noXLSX, "no-xlsx", false, noXLSXHelp)
	rf.register(c)
	return c
}

// onlySet checks --only names against the collectors.
func onlySet(only []string, cs []engine.Collector) (map[string]bool, error) {
	known := map[string]bool{}
	for _, c := range cs {
		known[c.Name()] = true
	}
	set := map[string]bool{}
	for _, o := range only {
		if !known[o] {
			return nil, fmt.Errorf("--only %q: unknown collector (see: muncher collectors)", o)
		}
		set[o] = true
	}
	return set, nil
}

func reportCmd(logger func() *slog.Logger) *cobra.Command {
	var profile string
	var noXLSX bool
	c := &cobra.Command{
		Use:   "report <run-dir>",
		Short: "Write report.md, report.json, findings.csv and report.xlsx",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := run.Open(args[0])
			if err != nil {
				return err
			}
			if err := setProfile(cmd, &d, profile); err != nil {
				return err
			}
			s, err := store.Open(d.DB())
			if err != nil {
				return err
			}
			defer s.Close()
			// Older runs: compute the triage context of findings from the mirrors.
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			defer stop()
			if err := collectors.BackfillCtx(ctx, &engine.Env{Run: d, Store: s, Log: logger()}); err != nil {
				return err
			}
			rep, err := report.Build(d, s)
			if err != nil {
				return err
			}
			w, err := report.Write(d, rep, report.WriteOptions{NoXLSX: noXLSX})
			if err != nil {
				return err
			}
			fmt.Printf("%s\n%s\n%s\n", w.Markdown, w.JSON, w.CSV)
			printWorkbook(os.Stdout, os.Stderr, "", w)
			return nil
		},
	}
	c.Flags().StringVar(&profile, "profile", "", profileHelp)
	c.Flags().BoolVar(&noXLSX, "no-xlsx", false, noXLSXHelp)
	return c
}

const noXLSXHelp = "do not write report.xlsx (the workbook copy of the report and findings.csv)"

// printWorkbook prints the workbook path after label, or a warning when it
// could not be written. A workbook failure does not fail the command: the
// other report files are complete.
func printWorkbook(out, errOut io.Writer, label string, w report.Written) {
	switch {
	case w.XLSXErr != nil:
		fmt.Fprintf(errOut, "warning: workbook not written: %v\n", w.XLSXErr)
	case w.XLSX != "":
		fmt.Fprintf(out, "%s%s\n", label, w.XLSX)
	}
}

func collectorsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "collectors",
		Short: "List collectors in pipeline order, with their source and whether they need --active",
		Run: func(cmd *cobra.Command, _ []string) {
			printCollectors(cmd.OutOrStdout(), collectors.All())
		},
	}
}

// printCollectors writes one line per collector: name, source ("-" when it
// cannot be turned off) and "active" when it needs --active.
func printCollectors(w io.Writer, cs []engine.Collector) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "COLLECTOR\tSOURCE\tACTIVE")
	for _, c := range cs {
		src, act := engine.SourceOf(c), "-"
		if src == "" {
			src = "-"
		}
		if engine.IsActive(c) {
			act = "active"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", c.Name(), src, act)
	}
	tw.Flush()
}
