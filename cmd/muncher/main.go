// Command muncher is the deterministic collector for secretMuncher.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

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
			d, err := run.Create(out, run.Config{Company: company, Domains: domains, Orgs: orgs, Profile: profile})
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
	c := &cobra.Command{
		Use:   "run <run-dir>",
		Short: "Run collectors until nothing new is found (resumable)",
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
			log := logger()
			h := fetch.New(d.Raw())
			tokens := github.TokensFromEnv()
			gh := github.New(h, tokens)
			if !gh.Authenticated() {
				log.Warn("no GitHub token (set GITHUB_TOKENS or log in with gh): 60 requests/hour, search will be thin")
				_ = s.AddGap("engine", "github", "ran without a GitHub token")
			} else {
				log.Info("github tokens", "count", len(tokens))
			}
			opts.Only = map[string]bool{}
			known := map[string]bool{}
			for _, c := range collectors.All() {
				known[c.Name()] = true
			}
			for _, o := range only {
				if !known[o] {
					return fmt.Errorf("--only %q: unknown collector (see: muncher collectors)", o)
				}
				opts.Only[o] = true
			}
			if opts.MaxRounds < 1 || opts.Concurrency < 1 || opts.MaxAttempts < 1 || opts.MaxDepth < 0 {
				return fmt.Errorf("--rounds, --concurrency and --max-attempts must be at least 1, --max-depth at least 0")
			}
			en := &engine.Engine{
				Env:        &engine.Env{Run: d, Store: s, HTTP: h, GitHub: gh, Log: log},
				Collectors: collectors.All(),
				Finalizers: collectors.Finalizers(),
				Opts:       opts,
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			defer stop()
			if err := en.Run(ctx); err != nil {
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
			_, md, err := report.Write(d, rep)
			if err != nil {
				return err
			}
			fmt.Printf("report: %s\nfindings: %s\n", md, filepath.Join(filepath.Dir(md), "findings.csv"))
			return nil
		},
	}
	c.Flags().IntVar(&opts.MaxRounds, "rounds", 30, "maximum rounds that run jobs (finalizer-only rounds are not counted)")
	c.Flags().IntVar(&opts.MaxDepth, "max-depth", 8, "maximum pivot depth from the seeds")
	c.Flags().IntVar(&opts.Concurrency, "concurrency", 4, "parallel jobs")
	c.Flags().IntVar(&opts.MaxAttempts, "max-attempts", 3, "retry failed jobs on later runs up to this many attempts")
	c.Flags().StringSliceVar(&only, "only", nil, "run only these collectors (see `muncher collectors`)")
	c.Flags().StringVar(&profile, "profile", "", profileHelp)
	return c
}

func reportCmd(logger func() *slog.Logger) *cobra.Command {
	var profile string
	c := &cobra.Command{
		Use:   "report <run-dir>",
		Short: "Write report.md and report.json",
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
			jp, mp, err := report.Write(d, rep)
			if err != nil {
				return err
			}
			fmt.Printf("%s\n%s\n%s\n", mp, jp, filepath.Join(filepath.Dir(mp), "findings.csv"))
			return nil
		},
	}
	c.Flags().StringVar(&profile, "profile", "", profileHelp)
	return c
}

func collectorsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "collectors",
		Short: "List collectors in pipeline order",
		Run: func(cmd *cobra.Command, _ []string) {
			for _, c := range collectors.All() {
				fmt.Println(c.Name())
			}
		},
	}
}
