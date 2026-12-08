# secretMuncher

Give it a company name and domain. It finds the company's online footprint, people, code accounts and repositories, scores how sure it is that each one belongs to the company, and records every gap in coverage. The collector, `muncher`, is fully deterministic. An AI stage comes later and works from the same run database.

See `docs/PLAN.md` for the design, `docs/STACK.md` for the tool stack, and `docs/research/` for the background.

## Status

| Milestone | State |
|---|---|
| D0 skeleton (store, HTTP layer, GitHub token pool, engine, report) | done |
| D1 company footprint (variants, homepage links, Wikidata, crt.sh, GitHub orgs, job boards) | done |
| D2 people (org members, contributors, git commit authors, hoardd, LinkedIn search, Hunter, email format) | done |
| D3 identity resolution (GitHub profiles, social links, GPG keys, exact author-email commit search, Gravatar, name search, GitLab and Hugging Face by username, pair scoring) | done |
| D4 code collection and scanning (employee repos and gists, full mirrors with PR heads, force-pushed and deleted-branch history, wikis, domain code search, gitleaks + TruffleHog, dedupe, findings.csv) | done |
| D5 bottom-up loop, other forges, packages (npm, PyPI), Kingfisher, Actions logs, BigQuery force-push table | next |
| A1–A2 | planned |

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

## Scanners

`scan_gitleaks` and `scan_trufflehog` run as subprocesses with verification off. Nothing found is ever tested against a live service. They are found on PATH, in `~/go/bin`, or through `MUNCHER_GITLEAKS` / `MUNCHER_TRUFFLEHOG`.

```
go install github.com/zricethezav/gitleaks/v8@latest
# TruffleHog cannot be built with go install; take the release binary and check it:
gh release download -R trufflesecurity/trufflehog -p '*_linux_amd64.tar.gz' -p '*checksums.txt'
sha256sum -c --ignore-missing *checksums.txt && tar -xzf *_linux_amd64.tar.gz trufflehog && install -m 0755 trufflehog ~/go/bin/
```

What gets cloned, by scope:

| Scope | What | Extra |
|---|---|---|
| `company` | Repos of company orgs (probable or better) | PR heads, commits recovered from force pushes and deleted branches (GitHub activity API), wiki |
| `employee` | Public repos of employee accounts (probable or better) | Forks only if they have commits of their own |
| `gist` | Gists of employee accounts | |
| `work_email_commits` | Any repo with commits authored from a company address | Only findings by those addresses are kept |
| `mentions_domain` | Code search hits for the seed domains | Listed, not cloned |

Repos over `MUNCHER_MAX_REPO_MB` (default 1024) are skipped and recorded as a gap.

## Optional sources

These collectors are skipped (and listed under Coverage with the fix) until configured. They run automatically on the next `muncher run` once set up. Keys can go in the environment or in `~/.config/secretmuncher/keys.env` as `KEY=value` lines.

| Collector | Setup |
|---|---|
| `hoardd` | `go install github.com/hoardd/hoardd-client@latest` and its `config.yml` at `~/.config/hoardd-client/config.yml`. `MUNCHER_HOARDD_LIMIT` (default 5000). |
| `linkedin_serp` | Self-hosted SearXNG: see `deploy/searxng/settings.yml`, then `SEARXNG_URL=http://127.0.0.1:8888`. Or `BRAVE_API_KEY`. `MUNCHER_SERP_PAGES` (default 5). |
| `hunter` | `HUNTERIO_API_KEY` (also read from `~/.config/hunter-io/.env`). `MUNCHER_HUNTER_MAX_REQUESTS` (default 1, 10 results). |
| `forge_usernames` | Works without setup. `GITLAB_TOKEN` (read_user scope) adds the GitLab organization, LinkedIn, X and website fields, which gitlab.com hides from anonymous calls. |
| `gravatar` | Works without setup. `GRAVATAR_API_KEY` raises the rate limit. |

## Run directory

| Path | Contents |
|---|---|
| `run.json` | Seeds |
| `run.db` | SQLite: entities, evidence (scored), edges, jobs, gaps |
| `raw/` | Every successful response body, for tracing evidence |
| `git/` | Bare mirrors (full history) |
| `findings/` | Context files: 20 lines either side of each secret, up to 3 per secret |
| `findings.csv` | Every secret location, values redacted |
| `report.md`, `report.json` | Output |

## Scoring

Every entity's score is the sum, over features, of the strongest evidence for that feature.

| Tier | Points |
|---|---|
| confirmed | ≥ 8 |
| probable | ≥ 5 |
| possible | ≥ 2 |

People and accounts are scored twice. Each one has its own affiliation score (does this belong to the company), and every person/account pair has an identity score built from the match table (work email in commits or on the profile +8, profile links back to the person's LinkedIn or X +8, Gravatar of the work email verifies the account +8, GPG key with the work email +6, profile names the employer +4, same name +2 or +1, login looks like the name +1). Pairs with only name and username evidence are capped at 3. Pairs at 8 or more are linked `same_as`, and each side then inherits the other's affiliation score (capped at 8), so an employee's personal account qualifies for code collection. Pairs at 5 to 7 are linked `maybe_same_as` for a human check.

Collectors that expand an entity further (for example, listing an org's repos) require probable or better. Everything below threshold is still listed in the report for review.

`runs/` is gitignored. It holds customer data.
