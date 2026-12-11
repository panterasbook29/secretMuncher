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
| D5 part 1: run-wide limits, sliced code and commit search, false-positive triage and graph fixes | done |
| D5 part 2: bottom-up loop, other forges (GitLab, Codeberg, Bitbucket, Hugging Face), packages (npm, PyPI), Kingfisher, BigQuery force-push table, GH Archive, xlsx report, author-only mirrors | built, documentation pending |
| D5 part 3: Actions logs, self-hosted forges, author-only mirrors for TruffleHog and Kingfisher | in progress |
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

`--profile training` (on `init`, `run` or `report`, saved in `run.json`) is for companies that publish lab, course and CTF material: secrets in those files rank lower. The report suggests it when that material is at least 5% of the findings across 5 or more repos.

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

Run-wide limits keep a large company from turning into thousands of clones. A repo stopped by a limit is recorded as a gap and picked up on the next `muncher run` once the limit is raised.

| Variable | Default | Limits |
|---|---|---|
| `MUNCHER_MAX_REPO_MB` | 1024 | Size of one repo |
| `MUNCHER_MAX_TOTAL_GB` | 100 | Total size of all mirrors (GitHub's size estimate) |
| `MUNCHER_MAX_MIRRORS` | 1000 | Mirrors of non-company repos (company repos only count toward disk) |
| `MUNCHER_MAX_THIRD_PARTY` | 200 | Of those, `work_email_commits` repos |
| `MUNCHER_CODE_SEARCH_REQUESTS` | 150 | Requests per domain code search (about 15 minutes) |
| `MUNCHER_COMMIT_SEARCH_REQUESTS` | 50 | Requests per company address commit search (100 commits each) |

GitHub returns at most 1,000 results per search query. A domain with more code search hits is searched again in file-size slices (`size:lo..hi`), and an address with more commits in author-date slices (`author-date:from..to`), halving each slice until it fits, within the request limit.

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

## Secret triage

Scanners run with verification off, so nothing is ever tested. Instead, every location of a secret is ranked from what the run database holds, and the secret takes its best location's rank.

- Base: a format-specific detector +3, a TruffleHog "keyword" detector (a keyword near a bare character class, listed in `internal/report/thdetectors.go`) +2, or +3 when the value is assigned to that keyword, a gitleaks generic rule 0.
- Raises: found by both scanners +1, company author +3, company repo or wiki +2, employee repo or gist +1, still in HEAD +1.
- Lowers: test or template paths, vendored code, data dumps and binaries, commits inherited by a fork, CTF write-ups, placeholders, elided or sequential values, expired or sample tokens. Only the strongest placeholder-type penalty counts.
- Tiers: high (6 or more), medium (3 to 5), low.

A location that is certainly not a usable secret is hidden: **noise** (GUIDs and hashes under non-credential keys, lockfile integrity hashes, PEM markers with no key body, URL path segments, slices of encoded blobs, placeholder connection strings) or **drop** (public keys and certificates, published documentation constants, sample JWTs). A secret is hidden only when every one of its locations is. Hidden secrets stay in `findings.csv` and `report.json` with the reason, and `report.md` counts them by reason.

Each finding carries a context record (`finding.ctx`: the line, nearby lines, key names, encoded-run length, PEM armor, sibling key generators), computed once from the mirror at scan time. `muncher report` computes it for older runs. A private key that a scanner cut off at the next key's BEGIN marker is recovered as its own finding.

`report.json` gives a location's key name only when its line assigns the value to that name (`key=`, `key:`, `"key":`, `<key>`, `--key`), so a neighbouring value in a list or an `id:secret` pair is never exported as a name.

## Repository scope

- Private repos (visible only because the operator's token can read them) are never cloned. Those owned by an account or org tied to the target are listed in their own section; all others are left out of the report, so another client's repos never reach it.
- A repo found only through commit search (`work_email_commits`) is not cloned when every company-address commit it holds is already in a fully mirrored repo (re-uploads and copies). A repo whose commit list may be incomplete (over 200 commits from one address, or a search cut short) is always cloned. If the mirror it copies goes away, the copy is queued again.
- Repos that only mention a company domain are not cloned. The report lists the leads (owner tied to the company, or config files) and counts the rest by kind: news feeds, detection rules, files vendored in many repos, re-uploads, link lists, blog posts.
- An org that the company-name search found and that owns a non-fork repo with commits from a real company address is promoted to probable, so its public repos are collected.

## Identities

- Shared mailboxes (info@, consulting@, security@, ...) never become people.
- Placeholder and machine-local git addresses (you@example.com, root@localhost, dev@laptop.local) score 0. A machine-local host that names the company (jdoe@corp.acme.local) is reported as an internal hostname.
- A name-matched account gets +6 when it works in 2 or more company repos where the person's real company address committed, and +6 when it owns a non-fork repo with that address's commits (5 each when the name is common).
- Re-uploads never count as owning someone's work. A repo is a copy when every company-address commit in it is also in another owner's repo that outranks it: company over employee over the rest, and among equals the repo created first on GitHub. A fork is never an original. Copies tie no account to a person and promote no org.
- Setup-guide git names ("Your Name", "First Last", "Your Real Name") never become people, so they cannot merge different employees.
- An account whose only evidence is one contribution to a company repo is marked "(one contribution only)", unless it also commits from an address on a company domain (seed or footprint domain, or one holding the company name).
- An employer field with the company's acronym counts only when something else ties the account to the company.
- Deleted or renamed accounts are listed apart. GitHub's numeric id (from `<id>+<login>@users.noreply.github.com`) ties a renamed login to its new name.

`runs/` is gitignored. It holds customer data.
