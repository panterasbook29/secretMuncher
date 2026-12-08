# secretMuncher

Give it a company name and domain. It finds the company's online footprint, people, code accounts and repositories, scores how sure it is that each one belongs to the company, and records every gap in coverage. The collector, `muncher`, is fully deterministic. An AI stage comes later and works from the same run database.

See `docs/PLAN.md` for the design, `docs/STACK.md` for the tool stack, and `docs/research/` for the background.

## Status

| Milestone | State |
|---|---|
| D0 skeleton (store, HTTP layer, GitHub token pool, engine, report) | done |
| D1 company footprint (variants, homepage links, Wikidata, crt.sh, GitHub orgs, job boards) | done |
| D2 people (org members, contributors, git commit authors, hoardd, LinkedIn search, Hunter, email format) | done |
| D3 identity resolution (person to code accounts) | next |
| D4–D5, A1–A2 | planned |

## Build

```
go build -o muncher ./cmd/muncher
go test ./...
```

## Use

```
muncher init -c "Acme Corp" -d acme.com -d acme.io -o runs/acme   # optional: --org github:acme-labs
muncher run runs/acme                                              # resumable; rerun to retry failed jobs
muncher report runs/acme                                           # runs/acme/report.md + report.json
muncher collectors                                                 # list collectors, use with --only
```

GitHub tokens come from `GITHUB_TOKENS` (comma separated, ideally from different users), then `GITHUB_TOKEN`, then `gh auth token`.

## Optional sources

These collectors are skipped (and listed under Coverage with the fix) until configured. They run automatically on the next `muncher run` once set up. Keys can go in the environment or in `~/.config/secretmuncher/keys.env` as `KEY=value` lines.

| Collector | Setup |
|---|---|
| `hoardd` | `go install github.com/hoardd/hoardd-client@latest` and its `config.yml` at `~/.config/hoardd-client/config.yml`. `MUNCHER_HOARDD_LIMIT` (default 5000). |
| `linkedin_serp` | Self-hosted SearXNG: see `deploy/searxng/settings.yml`, then `SEARXNG_URL=http://127.0.0.1:8888`. Or `BRAVE_API_KEY`. `MUNCHER_SERP_PAGES` (default 5). |
| `hunter` | `HUNTERIO_API_KEY` (also read from `~/.config/hunter-io/.env`). `MUNCHER_HUNTER_MAX_REQUESTS` (default 1, 10 results). |

## Run directory

| Path | Contents |
|---|---|
| `run.json` | Seeds |
| `run.db` | SQLite: entities, evidence (scored), edges, jobs, gaps |
| `raw/` | Every successful response body, for tracing evidence |
| `report.md`, `report.json` | Output |

## Scoring

Every entity's score is the sum, over features, of the strongest evidence for that feature.

| Tier | Points |
|---|---|
| confirmed | ≥ 8 |
| probable | ≥ 5 |
| possible | ≥ 2 |

Collectors that expand an entity further (for example, listing an org's repos) require probable or better. Everything below threshold is still listed in the report for review.

`runs/` is gitignored. It holds customer data.
