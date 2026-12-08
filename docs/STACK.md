# secretMuncher tool stack (free first)

Legend:
- **Free**: no cost.
- **Free tier**: has a monthly free quota.
- **Have**: the team already pays for it or runs it.
- **Paid**: optional, and off unless configured.

## Core

| Need | Pick | Cost | Notes |
|---|---|---|---|
| Collector language | Go 1.23+ | Free | Single binary `muncher` |
| AI stage | Python 3.12 | Free | `munch-ai` |
| Run DB | SQLite via `modernc.org/sqlite` (pure Go, no CGO) + `sqlite3` in Python | Free | One file per engagement |
| CLI | `spf13/cobra` | Free | |
| HTTP | `net/http` + `hashicorp/go-retryablehttp` + an ETag disk cache | Free | Backoff that honors `retry-after` |
| GitHub API | `google/go-github` (REST) + `shurcooL/githubv4` (GraphQL) | Free | Token pool from 2–3 real user accounts |
| Git | System `git` (`clone --mirror`, `fetch <sha>`) | Free | Hooks disabled, no system config |
| Reports | `xuri/excelize` (xlsx) + Go `html/template` | Free | |
| Image hashing | `corona10/goimagehash` (pHash, dHash) | Free | Avatar matching |
| Name/domain parsing | `golang.org/x/net/publicsuffix`, `x/text` (strip diacritics) | Free | |

## Stage 1: company footprint

| Need | Pick | Cost |
|---|---|---|
| Domains | `crt.sh` JSON, `subfinder` (ProjectDiscovery, passive sources), existing scope and DNS enumeration output | Free / Have |
| Social accounts | Homepage crawl (JSON-LD `sameAs`, `rel=me`, footer links) + **Wikidata SPARQL** (`query.wikidata.org`) | Free |
| Code orgs | GitHub `/search/users type:org` + `/orgs/{x}` `is_verified`, GitLab `/api/v4/groups`, Hugging Face `/api/organizations`, Docker Hub `/v2/repositories/{ns}`, npm `scope:` search | Free |
| Job ads | Greenhouse, Lever and Ashby public board APIs | Free |
| Email format | Commit emails from org repos, PGP keyservers, **Hunter** pattern | Free / Have (`HUNTERIO_API_KEY`) |
| Host fingerprinting | `httpx` (ProjectDiscovery) | Free |
| Exposed `.git` etc. | `nuclei` exposure templates + `goop` / `git-dumper` | Free |
| Shodan | Shodan API | Have |

## Stage 2: people

| Need | Pick | Cost |
|---|---|---|
| LinkedIn employees | **hoardd** `leak_linked*` via `hoardd-client` | Have |
| Search-engine dorks | **SearXNG, self-hosted** (meta-search over Google, Bing, DDG, Brave; free, no key). Fall back to the Brave Search API and SerpApi free quotas. | Free / Free tier |
| LinkedIn dork logic | Reimplement CrossLinked's query and name-parse logic in Go (about 100 lines) | Free |
| Engineering staff | Hunter domain search `department=it,engineering` | Have / Free tier |
| GitHub org people | Public members, contributors, commit authors | Free |
| Social | Bluesky `searchActors` (no auth), YouTube Data API (free quota), Sessionize / Speaker Deck dorks via SearXNG | Free |
| Research / patents | OpenAlex, ORCID public API, Semantic Scholar, Google Patents dorks | Free |

## Stage 3–4: identifiers and identity resolution

| Need | Pick | Cost |
|---|---|---|
| Person → GitHub | `/users/{u}/social_accounts`, `fullname:` search, profile fields, exact `author-email:` commit search, `.gpg` UIDs | Free |
| Email → GitHub (optional, RoE flag) | **GitFive** (burner GitHub account) | Free |
| Other platforms | GitLab users API, Hugging Face, npm packument, PyPI JSON, Docker Hub, Stack Exchange API (free key, 10k/day), dev.to API | Free |
| Username corroboration | **WhatsMyName** `wmn-data.json` (data only; run our own strict checks on about 15 code sites). `maigret` for manual deep dives. | Free |
| Gravatar | v3 API by SHA256 of the email | Free |
| M365 account check (RoE flag) | OneDrive user enumeration, AADInternals | Have |
| Personal emails/handles (RoE flag) | target reconnaissance (hoardd) | Have |

## Stage 5: code collection

| Need | Pick | Cost |
|---|---|---|
| Repos, gists, wikis | GitHub GraphQL + `git clone --mirror` | Free |
| Force-pushed history | Truffle's public BigQuery table `force_push_commits.pushes` + GitHub `/repos/{o}/{r}/activity` | Free (BigQuery free tier: 1 TiB/month) |
| Historic commit emails `@domain` | GH Archive on BigQuery | Free tier for one dry-run-checked query, then about $6/TiB. Keep it optional. |
| Deleted repos | Wayback CDX API, Software Heritage API | Free |
| Code search | GitHub `/search/code` + `/search/issues` (sharded), Sourcegraph stream API | Free |
| Other forges | GitLab.com API, Codeberg/Gitea API, Bitbucket and Azure DevOps slug probes, `site:` dorks via SearXNG | Free |
| Self-hosted forges | Port of `atlassian_selfhosted_scan.py` + GitLab/Gitea/Jenkins/Sonar/Nexus anonymous APIs | Free |
| Packages / images | npm, PyPI, Maven, NuGet registry APIs, `crane` / `skopeo` for image layers | Free |
| Hidden fork commits (optional, slow) | `trufflehog github-experimental --object-discovery` | Free |

## Stage 6: scanning

| Need | Pick | Cost | License |
|---|---|---|---|
| Regex scan of full git history | **gitleaks** as a Go library | Free | MIT |
| Broad detectors, later verification | **TruffleHog** binary (subprocess, `--no-verification`) | Free | AGPL-3.0, so run it as a separate process and don't link it |
| Second opinion + identity-only validation | **Kingfisher** binary (`--no-validate` during scanning) | Free | Apache-2.0 |
| Extra rules | **Titus** (Praetorian, Go) | Free | Apache-2.0 |
| PDF/Office text | Port from `scanner.py` (`pdfplumber`, `python-docx`, `openpyxl`) | Free | |

## Stage 7: AI

| Need | Pick | Cost |
|---|---|---|
| Dig agent | **Claude Agent SDK** (Python) with in-process typed tools | API tokens. Estimate: under $15 per engagement. |
| Cheaper path for the prototype | `claude -p --output-format json --json-schema` with a small MCP server exposing the same read-only tools | Uses the existing Claude Code plan, no separate API bill |
| Triage | Haiku through the Message Batches API (50% off) | About $0.004 per repo |
| Structured output | JSON schema via `output_config.format` / `--json-schema` | |
| Analyst review page | Local HTML + a small `http.server` endpoint writing decisions to SQLite | Free |

## Deliberately not used

| Tool | Why |
|---|---|
| Logged-in LinkedIn scrapers (linkedin2username), Proxycurl-style vendors | ToS and legal risk, burns accounts |
| X API | Pay-per-use. Use dorks instead. |
| Google Custom Search API | Shuts down 2027-01-01 |
| Bing Search API | Retired Aug 2025 |
| holehe, SMTP RCPT probing | Active against the target or third parties, can alert employees |
| People Data Labs, Crunchbase, IntelX | Paid. Plug them in later as optional collectors if the free sources leave gaps. |
| BBOT, SpiderFoot as dependencies | Use as references for module ideas. BBOT is AGPL Python, and SpiderFoot is barely maintained. |

## Keys and accounts to set up

| Key / account | Status |
|---|---|
| 2–3 GitHub PATs from real team accounts | Required |
| Hunter API key | Already exists in the team setup |
| hoardd `config.yml` | Comes with hoardd access |
| Stack Exchange app key | Free |
| YouTube Data API key | Free |
| GCP project with BigQuery (free tier) | Optional |
| Brave or SerpApi free key, as a fallback to SearXNG | Optional |
| One burner GitHub account for GitFive | Optional, RoE flag |
| Anthropic API key | Or use `claude -p` for the prototype |
| SearXNG | One Docker container on the scan host |
