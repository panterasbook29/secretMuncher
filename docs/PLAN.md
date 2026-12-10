# secretMuncher: plan (people-first)

**Input:** a company name, plus a domain if you have one.

**Output:** the company's people and code accounts, every repo tied to them, the secrets in those repos, and analyst-ready activity and finding drafts.

**How:** run OSINT and social-media scraping to find the company's footprint and its employees. Resolve each employee to their code accounts. Pull and scan everything. An AI agent then digs deeper: it confirms identities, finds more accounts and repos, reads suspicious files, and triages findings.

**Stack:**
- **Go** for the collectors, fetching and scanning, in one binary called `muncher`.
- **Python** for the AI stage, `munch-ai`.
- The two share a SQLite run database plus a file store.

Research is in `docs/research/`:

| File | Topic |
|---|---|
| `05-people-and-identity-resolution.md` | Company socials, employee discovery, email format, person → code account matching, legal/OPSEC |
| `04-github-discovery.md` | GitHub org/user/code search, history and deleted content, rate limits |
| `02-non-github-sources.md` | GitLab, self-hosted forges, package registries, Docker, Postman, Hugging Face |
| `03-ai-validation-stage.md` | LLM triage prior art, validators, agent guardrails, scoring, evaluation |

---

## 1. Pipeline

```
company name (+ domain)
  │
  ├─1─► COMPANY FOOTPRINT    domains, social accounts, code orgs, job ads, email format
  │
  ├─2─► PEOPLE               employees + titles + handles  (role-filtered to technical staff)
  │
  ├─3─► IDENTIFIERS          work emails, usernames, social handles, avatars
  │
  ├─4─► IDENTITY RESOLUTION  person ──► GitHub / GitLab / HF / npm / PyPI / Docker / StackOverflow accounts (scored)
  │
  ├─5─► CODE COLLECTION      repos, gists, forks, wikis, history, packages, images (+ org repos, code search)
  │
  ├─6─► SCAN                 gitleaks + trufflehog + kingfisher (no verification), dedupe
  │
  └─7─► AI DIG + TRIAGE      agent per person/account: confirm, pivot, read, classify  ──► analyst review ──► validate ──► drafts
           │
           └──── new people / emails / handles / orgs found in code feed back into 2–4 (loop until nothing new)
```

The loop runs in both directions:
- **Top-down:** people lead to accounts, and accounts lead to repos.
- **Bottom-up:** commit emails and contributors in the company's own repos lead back to more people.

---

## 2. Stages

### Stage 1: company footprint

| Collector | Source | Gives |
|---|---|---|
| `domains` | User input, plus a homepage crawl, cert transparency (crt.sh) and reverse WHOIS. Reuse existing scope and DNS enumeration output where it exists. | All company domains |
| `socials` | Homepage and footer crawl (JSON-LD `sameAs`, `rel=me`, links), then Wikidata SPARQL (official site → LinkedIn, X, GitHub, YouTube and Mastodon IDs), then search dorks | LinkedIn company page, X, Bluesky, YouTube, engineering blog, Medium |
| `code_orgs` | GitHub org search on name variants, keeping orgs where **`is_verified` and the blog or email domain matches**. Also GitLab groups, Hugging Face orgs, Docker Hub and npm scopes, plus any links found by the crawl. | The company's own code orgs |
| `jobs` | Public ATS APIs: Greenhouse, Lever, Ashby (guess the board slug) | Tech stack, internal tool names, sometimes hiring-manager names. These become indicators for the AI stage. |
| `email_format` | Hunter `pattern`, commit emails in org repos, PGP keyservers | For example `{first}.{last}@acme.com` |

### Stage 2: people

| Collector | Source | Notes |
|---|---|---|
| `hoardd_linkedin` | hoardd `leak_linked*` index by `email:"<domain>"` | Best source when available: names, titles, LinkedIn slugs, X handles, emails. Check whether the index has GitHub fields. |
| `serp_linkedin` | SerpApi or Brave: `site:linkedin.com/in "<Company>" (engineer OR devops OR sre OR developer OR data OR security)`. Reimplement CrossLinked's logic. | Logged-out search only. **Never use logged-in LinkedIn automation or scraping vendors** (Proxycurl was sued and shut down in 2025). |
| `hunter_people` | Hunter domain search filtered to `department=it,engineering` | Gives names, positions and source URLs |
| `pdl` (optional, paid) | People Data Labs person search with an engineering role filter | Records often include `github_username`, which is a direct shortcut. |
| `gh_org_people` | Public members of the company's GitHub org, contributors, and commit authors using `@domain` emails | People who are already code accounts |
| `social_search` | Bluesky `searchActors`, X via search dorks, conference talks (Sessionize, YouTube, Speaker Deck), engineering blog bylines, OpenAlex/ORCID, patents | Speakers and blog authors usually link their GitHub. |

**Role filter.** Rank people by title (engineering, DevOps, SRE, data, IT, security, then everyone else). Technical staff get resolved first. Non-technical staff are kept with a minimal record only.

**Person dedupe.** Merge records on normalized name plus LinkedIn slug or email.

### Stage 3: identifiers

- Work email = the email format applied to the name. Emails seen directly in sources win over generated ones.
- Username candidates: name permutations, the email local-part, and known social handles. Cap at about 20 per person.
- Avatar URLs from LinkedIn search snippets, X, and talk pages.
- **Active checks are off by default and need an RoE flag:** M365 `GetCredentialType` and the OneDrive oracle (reuse an existing OneDrive enumeration tool). Personal emails and handles from target reconnaissance need the same flag. Never use SMTP RCPT probing or holehe-style sign-up oracles.

### Stage 4: identity resolution (person → code accounts)

| Platform | Lookups |
|---|---|
| GitHub | `/users/{u}/social_accounts` (a LinkedIn link back to the person is near-proof), `fullname:"…"` plus location search, the `company`/`bio`/`blog` profile fields, an exact-match `author-email:<work email>` commit search as an email → account lookup, `.gpg` UIDs, noreply emails. GitFive-style commit spoofing is optional, needs a burner account, and stays off by default. |
| GitLab, Hugging Face, Docker Hub | User APIs by username plus profile links |
| npm, PyPI | Maintainer and author emails matching work emails |
| Stack Exchange, dev.to, Medium | Name search, then the website and GitHub links on the profile |
| Gravatar | SHA256 of the work email → linked accounts |
| Username checks | A strict WhatsMyName-style check against about 15 code platforms, used only to corroborate |

**Match score** (from research `05`):

| Evidence | Points |
|---|---|
| Account links back to the person's LinkedIn, X or site, or has a Keybase proof | +8 |
| Commit or package email = the person's work email | +8 |
| `rel=me` from the person's talk or company page | +6 |
| Public member of the company org, or commits to org repos | +5 |
| `company`/bio names the employer | +4 |
| Avatar pHash match (not a default avatar) | +4 |
| Gravatar of the work email verifies the account | +8 (+4 for a guessed address) |
| Exact full name | +2 for a rare name, +1 for a common one |
| Username = name permutation or email local-part | +1 (+2 for an exact local-part match) |
| Location match / tech stack overlap with job ads | +1 each |
| Contradiction (different current employer, country, or timeline) | −4 each |

- **≥ 8 Confirmed:** fed to stage 5 automatically.
- **5–7 Probable:** fed to stage 5 and the AI agent with a "verify" flag.
- **< 5:** listed in a "considered but excluded" appendix with the reason.

Name-only matches are capped at 3. Every point stores an evidence row (URL, value, timestamp), so any score can be explained. Weights are calibrated later on past engagements (section 6).

### Stage 5: code collection

For every account at Probable or above, and every company org:
- Repos, including forks (marked if they have commits beyond the upstream), gists, wikis (`.wiki.git`) and Pages.
- Full-history bare mirrors stored at `store/git/<host>/<owner>/<repo>.git`, with hooks disabled.
- The company's own repos also get:
  - force-pushed and deleted history: Truffle's free BigQuery force-push table, the GitHub `/activity` API, Wayback and Software Heritage
  - Actions logs

Company-wide searches:
- Sharded GitHub code and issue search for the domains, `@domain`, internal hostnames from job ads and scans, and product names.
- Sourcegraph.
- GitLab project search.
- Search-engine `site:` dorks for Bitbucket, Azure DevOps and Codeberg.

Later tiers:
- The customer's self-hosted forges and CI (GitLab, Gitea, Bitbucket DC, Jenkins, SonarQube, Nexus), found from subdomains.
- Exposed `.git` directories.
- npm, PyPI and Docker Hub artifacts published by matched people.
- GH Archive on BigQuery: `@domain` commit emails before Oct 2025, which surfaces employees' personal repos bottom-up.

### Stage 6: scan

Run these with no network verification:
- gitleaks as a library, with our rules loaded correctly
- TruffleHog with `--no-verification`
- Kingfisher with `--no-validate`

Group the results by (detector, secret hash). Record the file, commit, author email, date, whether the commit is still reachable from HEAD, and a ±20-line context file. Keep the binary deny-list and the PDF/Office extraction from `scanner.py`.

### Stage 7: AI dig and triage (`munch-ai`)

1. **Dig agent** (Sonnet on the Claude Agent SDK), one run per person or account at Probable and above.
   - **Goals:**
     - Confirm or reject the identity.
     - Find more accounts.
     - Decide which repos are worth a deep read.
     - Read files that look suspicious (company domains, internal hostnames, configs).
     - Propose pivots: new people, emails, orgs.
   - **Tools.** All are typed and read-only, and they wrap `muncher` lookups:
     - `get_person`, `get_account`, `get_evidence`
     - `github_profile`, `list_repos`, `list_gists`, `commit_emails`
     - `read_file(repo, path)`, which returns content wrapped as untrusted
     - `search_code` (the query must include a company indicator)
     - `platform_lookup`
     - `propose_pivot`, which only adds to the queue. Pivots that match the company's domains or orgs are accepted automatically; the rest go to the analyst. Max depth 2, max 25 per person.
     - `submit_assessment`
   - The agent never gets a shell, a raw HTTP fetch, file writes, or raw secret values.
   - Every claim in the assessment must cite evidence IDs. The agent can move a match score by at most ±3 points, and the change is shown separately from the deterministic score.
2. **Triage** (Haiku through the Message Batches API). Each secret group is classified as `real | placeholder | test_fixture | public_example | non_secret`. The model sees a redacted value (prefix, suffix, length, hash).
3. **Analyst review.** A local HTML page to approve or reject people ↔ account matches, pivots, and the list of credentials to validate.
4. **Validation.** Runs only with an RoE flag and is done by code, not the agent:
   - identity-only checks (`sts get-caller-identity`, GitHub `/user`, Slack `auth.test`)
   - each credential checked once, from the engagement's egress IP
   - never revoke
5. **Report.** Produces:
   - xlsx and HTML files with three views: people, accounts and findings
   - a coverage report listing every rate limit, failure and skipped source
   - the "considered but excluded" appendix
   - Activity and finding drafts for the reporting workflow

**Prompt injection.** Repos, bios and READMEs are attacker-controlled text. Defenses:
- Wrap them in `<untrusted_content>` tags.
- Strip hidden Unicode and HTML comments.
- Give the agent no dangerous tools.
- Anchor scores in deterministic evidence.
- Enforce budgets.
- Include canary repos in the eval set.

---

## 3. Data model (SQLite)

```
person(id, name, name_norm, title, role_class, linkedin_slug, location, status[current|former|unknown], sources)
identifier(id, person_id, kind[work_email|personal_email|username|x|bluesky|avatar_hash|gravatar], value, generated bool)
account(id, platform, handle, url, profile_json)
match(person_id, account_id, det_points, ai_delta, tier, updated_at)
org(id, platform, handle, is_verified, domain_match)
repo(id, platform, owner, name, fork, ahead_of_parent, mirror_path)
evidence(id, subject_kind, subject_id, feature, points, source, url, value, retrieved_at)
finding / finding_group / triage / validation        -- as in research 03
job(id, collector, subject, state, attempts, error)  -- resumable runs + coverage report
```

PII handling:
- Store only name, title, work email and public handles.
- Personal emails are hashed unless the RoE flag is on.
- The database is encrypted per engagement and purged at engagement close.

---

## 4. CLI sketch

```
muncher init     --company "Acme Corp" [--domain acme.com] [--roe roe.yaml] -o runs/acme
muncher footprint runs/acme          # stage 1
muncher people    runs/acme          # stage 2-3
muncher resolve   runs/acme          # stage 4
muncher collect   runs/acme          # stage 5
muncher scan      runs/acme          # stage 6
muncher loop      runs/acme          # 2-6 repeated until nothing new
munch-ai dig      runs/acme
munch-ai triage   runs/acme
munch-ai review   runs/acme          # opens the analyst review page
munch-ai validate runs/acme          # RoE flag required
muncher report    runs/acme --xlsx --html
```

---

## 5. Milestones

**Deterministic first.** The AI stage is added only after `muncher` alone is solid and measured. Every stage below runs with no LLM.

| M | Build | Done when |
|---|---|---|
| D0 | Skeleton: Go module, SQLite schema, HTTP layer (retry, `retry-after`, per-host pacing), GitHub token pool, collector engine with job/coverage tracking, `report` | An end-to-end run on a test target writes a coverage report with zero silent gaps |
| D1 | Stage 1 footprint: seeds and name variants, homepage social links, Wikidata, GitHub orgs with `is_verified` scoring, ATS job boards, crt.sh | Finds the official orgs and socials for past engagement customers |
| D2 | Stages 2–3 people: GitHub org people and commit authors, hoardd, SearXNG LinkedIn dorks, Hunter, email format | Person list for a past engagement matches or beats the manual workflow |
| D3 | Stage 4 identity resolution: GitHub (social_accounts, fullname, exact author-email), GPG UIDs, Gravatar, GitLab and HF by username, match scoring (done; npm and PyPI moved to D5) | Resolves known employee accounts from past engagements |
| D4 | Stages 5–6: mirrors, gists, force-push and deleted history, code search, gitleaks + TruffleHog, dedupe, CSV (done; Kingfisher, Actions logs, BigQuery and xlsx moved to D5) | Finds every repo and finding from past manual runs |
| D5 | Run-wide clone and disk limits, sliced code and commit search, false-positive triage (per-location context, rule families, noise and drop outcomes), private-repo, copy-repo and mention-noise handling, shared-repo identity links (done); bottom-up loop (commit authors, GH Archive), other forges, self-hosted forges, packages, Kingfisher, Actions logs, BigQuery, xlsx | Measurable recall gain |
| A1 | AI dig agent + triage + guardrails (reads the same run DB) | Finds accounts or repos D0–D5 missed, zero canary violations |
| A2 | Validation, MA/Finding drafts | Validation log shows identity-only calls from the engagement egress IP |

---

## 6. Evaluation

Use 10–20 past engagements as ground truth (people, accounts, repos, reported findings), split by customer. Track:
- people recall
- person ↔ account precision
- repo recall
- triage precision and recall
- analyst minutes per engagement

The baseline is the current workflow done by hand.

---

## 7. Decisions needed

1. **People sources:** confirm that hoardd `leak_linked*` may be used for this purpose (it is already used for SE prep), and pick the paid sources to buy (SerpApi or Brave, Hunter, optionally PDL).
2. **RoE wording** for active checks (M365 enumeration, GitFive commit spoofing) and for identity-only credential validation.
3. **Data retention policy** for employee PII collected by the tool (GDPR for EU staff).
4. **GitHub token pool** size, and a **BigQuery** billing account.
5. **Eval data:** which past engagements to use, and where to store the scrubbed labels.
