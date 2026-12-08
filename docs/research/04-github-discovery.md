# GitHub Repo Discovery for a Target Company (Recall-Maximizing Pipeline): State of the Art, Dec 2026

**What I checked myself.** I made a few harmless live API calls, using the reserved `example.com` domain, `octocat/Hello-World`, and metadata reads only. I also read primary docs and source code, and pulled each tool's repo metadata (`pushed_at` / archived status) on 2026-12-07. Items marked **[UNVERIFIED]** are from secondary sources or my own inference. I scanned no real organization.

---

## 0. The biggest change since 2024 (read first)

**GitHub removed `payload.commits[]` from PushEvent in the Events API.** It was announced 2025-08-08, tested in a brownout on 2025-09-08 and made permanent around 2025-10-07 ([changelog](https://github.blog/changelog/2025-08-08-upcoming-changes-to-github-events-api-payloads/), [DEV write-up](https://dev.to/flarecanary/github-silently-removed-payloadcommits-from-pushevent-heres-what-broke-and-how-to-catch-the-2i33)).

- GH Archive inherits the change. From 2025-10 onward `commits` is NULL, and only `before`, `head`, `ref`, `push_id` and `repository_id` remain ([dataset note](https://github.com/ssukharev/GitHub_BigData2026/releases/tag/data-gharchive-2026-11-17), [example](https://github.com/Thysrael/Horizon/pull/256)).
- Consequences:
  - Mining author emails out of GH Archive only works for data **before October 2025**.
  - Spotting a force push by its "zero commits" signature probably no longer works on post-Oct-2025 events **[UNVERIFIED]**. To fill that gap, use `/repos/{o}/{r}/activity?activity_type=force_push` (see §4).
- There was also an ingest gap from 2025-10-08 to 2025-10-14, losing about 600–1000 events per hour.

---

## 1. Finding the target's orgs

**Search endpoint.** `GET /search/users?q=<name>+type:org` (also `in:login`, `in:name`).

- Rate limit: 30 requests/min with a token, 10/min without.
- Each query returns at most 1000 results.
- Fuzz the name: strip "Inc/LLC/Corp", try hyphen and no-separator variants, and append suffixes like `-oss`, `-labs`, `-dev`, `-eng`, `-archive`.
- Docs: https://docs.github.com/en/rest/search/search

**Profile fields.** `GET /orgs/{org}` returns `blog`, `email`, `location`, `twitter_username` and **`is_verified`**. I confirmed `is_verified` live: it is `true` for `github`.

- `is_verified=true` means GitHub has verified that the org controls the domain in its `blog` or `email`. That makes `is_verified && host(blog) == target_domain` the strongest single ownership signal you can get without being a member.
- The verified badge can also come from a domain verified at the enterprise level ([docs](https://docs.github.com/en/enterprise-server@3.21/organizations/managing-organization-settings/verifying-or-approving-a-domain-for-your-organization)).

**GraphQL.** `Organization.domains(isVerified:)` exists in the [schema](https://docs.github.com/public/fpt/schema.docs.graphql), but it is useless to outsiders.

- I tested it: it returns `INSUFFICIENT_SCOPES … requires admin:org or admin:enterprise`.
- `Organization.isVerified` ("verified its profile email and website") is the same flag as REST `is_verified`.
- **There is no public API that maps a domain to the org that verified it.** Do it in reverse: generate candidate orgs, then filter on `is_verified` plus a matching domain.

**Enterprise slugs.** `enterprise(slug:)` in GraphQL needs `read:enterprise`, which I also tested, so you cannot enumerate an enterprise's member orgs.

- Fallback **[UNVERIFIED]**: scrape `https://github.com/enterprises/<slug>` by hand.

**Other ways to find org names:**

- Crawl the company website, `security.txt`, and package registries (npm/PyPI `repository` fields, Docker Hub, Postman) for `github.com/<x>` links. BBOT `code_repository` and `dockerhub` do this.
- GH Archive `org.login` / `repo.name` (§2) also surfaces **deleted** org repos.

---

## 2. Attributing employees and their personal accounts

**Commit search, `GET /search/commits?q=author-email:…`.** I tested it:

| Query | Result |
|---|---|
| `author-email:you@example.com` | 7.89M hits |
| `author-email:*@example.com` | **0** |
| `author-email:example.com` | matched only the literal address "example.com" |
| plain `example.com` | matched commit *messages*, not emails |

- **Wildcard and domain matching do not work.** The qualifier is exact-match only.
- Commit search only covers default branches ([docs](https://docs.github.com/en/search-github/searching-on-github/searching-commits)).
- Use it as an **email → login oracle**:
  1. Build candidate addresses from employee names (LinkedIn/hunter) and the company's email format.
  2. Query `author-email:<exact>`; each hit's `author.login` is the linked account.
- Cost: 1 search call per address at 30/min. Hammering it triggers secondary limits fast; I hit one after 3 quick unauthenticated calls.

**User search, `/search/users?q=<domain> in:email`.** This matches only *public* profile emails. My test on `example.com` returned 0, so expect low yield.

- BBOT's `github_usersearch` uses this approach.
- `company:` is **not** a documented users-search qualifier. Instead, post-filter the `company` field on fetched profiles (e.g. "@acme", "Acme Corp").

**Members and followers:**

- `GET /orgs/{org}/public_members` lists public members only.
- Also mine followers of the org and contributors to its repos: `GET /repos/{o}/{r}/contributors` and the commit authors of org repos.

**GH Archive on BigQuery** (dataset `githubarchive`; tables `day.YYYYMMDD`, `month.YYYYMM`, `year.YYYY`):

- **Actors who pushed to or opened PRs on org repos.** This works for all dates and is cheap because it never reads `payload`:
  ```sql
  SELECT actor.login, repo.name, COUNT(*) n, MIN(created_at), MAX(created_at)
  FROM `githubarchive.month.*`
  WHERE _TABLE_SUFFIX BETWEEN '201501' AND '202612'
    AND (org.login IN ('acme','acme-labs') OR STARTS_WITH(repo.name,'acme/'))
    AND type IN ('PushEvent','PullRequestEvent','CreateEvent','DeleteEvent')
  GROUP BY 1,2;
  ```
  This also lists **deleted** repo names and branches (via CreateEvent/DeleteEvent).
- **Payload emails ending in @domain** (useful only for data before Oct 2025):
  ```sql
  SELECT JSON_EXTRACT_SCALAR(c,'$.author.email') email, actor.login, repo.name, created_at
  FROM `githubarchive.month.*`, UNNEST(JSON_EXTRACT_ARRAY(payload,'$.commits')) c
  WHERE _TABLE_SUFFIX BETWEEN '202001' AND '202509' AND type='PushEvent'
    AND ENDS_WITH(LOWER(JSON_EXTRACT_SCALAR(c,'$.author.email')),'@acme.com');
  ```
  This finds employees pushing to *personal* repos, which is the highest-value attribution signal.
- **Cost:**
  - On-demand pricing is about $6.25/TiB with 1 TiB/month free.
  - Truffle puts a full-dataset query at about **$170** (README of [force-push-scanner](https://github.com/trufflesecurity/force-push-scanner)).
  - The `payload` column dominates cost. A multi-year email scan should cost tens of dollars; a query without `payload` should cost single-digit dollars **[UNVERIFIED estimate]**.
  - Always dry-run (`bq query --dry_run`) first, and use `_TABLE_SUFFIX` to limit months.
  - An old note says emails were hashed for a period in 2016 ([cirosantilli](https://github.com/cirosantilli/all-github-commit-emails)) **[UNVERIFIED for which months]**.
- **Older snapshot:** `bigquery-public-data.github_repos.commits` has author emails, but it is a stale sample of about 3M repos.

**GHTorrent** has been dead since around 2019–2021; don't build on it **[from memory, not re-verified]**.

**Email ↔ account tricks:**

- **Any commit, account → email.** `https://github.com/<o>/<r>/commit/<sha>.patch` reveals `From: Name <email>`. So do the `/repos/{o}/{r}/commits` API and `git log` on a clone.
- **Email → account, by spoofing.**
  1. Create a commit with `--author="x <target@acme.com>"` in a throwaway repo you own and push it.
  2. GitHub links the commit to the account whose verified email it is, including private emails.
  - [GitFive](https://github.com/mxrch/GitFive) (Python, last push 2025-10, needs a burner account) automates this, along with profile and SSH/GPG analysis.
  - Similar tools: [email2github](https://github.com/C3n7ral051nt4g3ncy/email2github), [osgint](https://github.com/hippiiee/osgint).
  - I did not test it in 2026, but it is widely reported as still working **[UNVERIFIED]**.
- **Public keys.** `https://github.com/<user>.gpg` contains GPG UIDs, often with work emails. `/<user>.keys` returns SSH keys, which you can pivot on to other accounts.

**Keybase / PGP keyservers:**

- Keybase lookup: `https://keybase.io/_/api/1.0/user/lookup.json?github=<login>`. Keybase is largely stagnant, so expect low yield.
- Hockeypuck/SKS-style servers: `https://keyserver.ubuntu.com/pks/lookup?op=index&search=acme.com` does substring search **[UNVERIFIED that domain-substring matching still works]**.
- keys.openpgp.org only supports exact-email lookups.

**Other tools:**

- [gitSome](https://github.com/chm0dx/gitSome) (Python) searches `/search/{commits,issues,…}?q="<domain>"` and supports fireprox IP rotation for unauthenticated search.
- [octosuite](https://github.com/bellingcat/octosuite) (Bellingcat, Python, active) is general profile OSINT.

---

## 3. Code search

**REST `/search/code`** ([docs](https://docs.github.com/en/rest/search/search)):

- Needs a token; **10 requests/min**; 1000-result cap per query.
- Default branch only; files under 384 KB.
- Queries over 256 characters, or with more than 5 AND/OR/NOT operators, are rejected. A query of qualifiers alone is invalid.
- It still runs on the **legacy engine with no regex**. GitHub staff say regex is "on our roadmap… delayed" ([discussion](https://github.com/orgs/community/discussions/102615)).
- Legacy search only indexes forks that have more stars than their parent **[from legacy docs, not re-checked]**.
- `incomplete_results=true` signals a timeout, so retry.

**Getting past the 1000-result cap by sharding:**

- Split `"acme.com"` into disjoint slices: `size:0..500`, `size:501..1000`, … (bisect until each slice has fewer than 1000 hits).
- Then split further by `extension:`, `language:`, `filename:` and `path:`.
- Pivot on strings like `"acme.com" NOT org:acme`, `"acme.internal"`, `"@acme.com"`, `"corp.acme"`, S3 bucket names, internal hostnames and Jira/Confluence URLs.
- [GitHound](https://github.com/tillson/git-hound) (Go, last push 2026-02) does dorks + `--many-results` (filter-splitting past 100 pages), `--dig-files` and `--dig-commits`, Gitleaks rules plus entropy scoring, and `--search-type ui`.
- [GitDorker](https://github.com/obheda12/GitDorker) (Python, last push 2024-08, effectively unmaintained) handles dork lists and token rotation.

**Web UI code search** (`github.com/search?type=code`, new engine) supports `/regex/` but needs a logged-in session. Automating it is fragile and a ToS gray area; GitHound's `ui` mode does it.

**Third-party code search:**

- **Sourcegraph:** `GET https://sourcegraph.com/.api/search/stream?q=context:global "acme.com" count:all` (SSE). It supports regex (`patterntype:regexp`). It answered HTTP 200 unauthenticated in my probe. Sourcegraph made its own repo private in 2024; the scope of its public index is unclear **[UNVERIFIED]**. [docs](https://sourcegraph.com/docs/api/stream_api)
- **grep.app (Vercel):** `GET https://grep.app/api/search?q=…` with `regexp=true`, `f.lang`, `f.repo`, `f.path` (from third-party crate docs). My probe from curl got a **"Vercel Security Checkpoint"** bot wall. There is no official API doc; treat it as best-effort.
- **searchcode:** it shut down in Aug 2025 and was rebooted around Dec 2025 ([blog](https://boyter.org/posts/searchcode-is-being-rebooted/)). The new API terms are unknown **[UNVERIFIED]**.
- **PublicWWW** indexes website HTML, not repos. Use it to find pages that link to `github.com/<org>`. It is paid.

---

## 4. History and deleted content

**Force-push "oops commits"** (Sharon Brizinov with Truffle, 2025):

- Zero-commit PushEvents in GH Archive mark force pushes; the `before` SHA is the overwritten commit. There are about 15M such events since 2020.
- Fetch the overwritten commit by:
  - `GET /repos/{o}/{r}/commits/{sha}`, or
  - `github.com/{o}/{r}/commit/{sha}.patch` (no documented limit, but a WAF sits in front), or
  - `git clone --filter=blob:none --no-checkout` followed by `git fetch origin <sha>`.
- Sources: [guest post](https://trufflesecurity.com/blog/guest-post-how-i-scanned-all-of-github-s-oops-commits-for-leaked-secrets), [tool post](https://trufflesecurity.com/blog/how-to-scan-force-pushed-commits-for-secrets).
- [force-push-scanner](https://github.com/trufflesecurity/force-push-scanner) (Python, AGPL):
  - Truffle maintains a public BigQuery table that is free to query: `SELECT * FROM external-truffle-security-gha.force_push_commits.pushes WHERE repo_org='<ORG>'`. It is updated daily.
  - A SQLite DB is also available behind a Google Form.
  - Its coverage after Oct 2025 is unknown given the payload change **[UNVERIFIED]**.

**`GET /repos/{o}/{r}/activity`** ([docs](https://docs.github.com/en/rest/repos/repos#list-repository-activities)):

- Filters: `activity_type=force_push|branch_deletion|push|…`.
- Returns `before`/`after` SHAs and the actor.
- I confirmed it returns 200 on a public repo **even without auth**.
- This is the post-2025 replacement for force-push detection, run per repo. The retention window is undocumented.

**CFOR / dangling commits** ([Truffle 2024](https://trufflesecurity.com/blog/anyone-can-access-deleted-and-private-repo-data-github)):

- Commits in a repo network stay reachable by SHA through *any* fork. That includes deleted forks, deleted branches, and private-then-public history. GitHub calls this intended behavior.
- Short SHAs can be brute-forced through GraphQL `object(expression:"abcd")`.
- TruffleHog runs this as `trufflehog github-experimental --repo <url> --object-discovery [--collision-threshold N] [--delete-cached-data]` (flags confirmed in `main.go`). It is alpha, takes 20 minutes to hours per repo, and caches results in `~/.trufflehog/valid_hidden.txt`.
- **Only run it on high-value org repos that have forks.**

**Software Heritage** ([API](https://archive.softwareheritage.org/api/)):

- `GET /api/1/origin/search/<term>/` finds archived origins such as `github.com/acme/...`, including deleted repos.
- Then use `/api/1/origin/<url>/visits/` → snapshot → the vault to download.
- Rate limits: 120 requests/hr anonymous, 1200/hr with a token.

**Wayback Machine CDX:** `http://web.archive.org/cdx/search/cdx?url=github.com/acme/*&output=json&collapse=urlkey&fl=original` (also query `gist.github.com/<user>/*`) yields names of deleted repos and gists.

---

## 5. Other GitHub surfaces

- **Gists.** `GET /users/{u}/gists` (with `since`) works. There is **no gist search API**; gist.github.com/search is web-only. Run it for every attributed employee. TruffleHog scans a user's gists by default (`--ignore-gists` turns that off) and has `--gist-comments`.
- **Pages.** `<org>.github.io` repos, plus custom domains: check the CNAME file in the repo and DNS CNAMEs pointing to `*.github.io`.
- **Actions:**
  - `GET /repos/{o}/{r}/actions/runs`, then `/actions/runs/{id}/logs` (a zip; a token is required even for public repos).
  - `/actions/artifacts` (the default retention cap for public repos is 90 days).
  - BBOT `github_workflows` downloads both.
  - For CI/CD weaknesses rather than discovery, use [poutine](https://github.com/boostsecurityio/poutine) (Go, active) and [gato-x](https://github.com/AdnaneKhan/gato-x) (Python, active), which also does org/user self-hosted-runner enumeration.
- **Packages.** `GET /orgs/{org}/packages?package_type=container` needs `read:packages`. Public images pull anonymously from ghcr.io; BBOT `docker_pull` handles this, and you can then scan image layers.
- **Codespaces/devcontainers.** Look for `.devcontainer/devcontainer.json` and `.env` in repos; this is ordinary code scanning. There is no public API for other people's codespaces.
- **Issues, PRs, discussions.** Use `/search/issues?q="acme.com"` (30/min, 1000 cap). Scan comments with TruffleHog `--issue-comments --pr-comments [--use-graphql] [--comments-timeframe N]`.
- **Wikis.** Clone `https://github.com/{o}/{r}.wiki.git`; it is a separate repo that often isn't scanned. TruffleHog has `--include-wikis`.

---

## 6. Tools: what to borrow

| Tool | Discovery role | Scanning role | Language / status (pushed_at) |
|---|---|---|---|
| **BBOT** | `github_org` (org + member repos, no key), `github_codesearch` (domain code search), `github_usersearch` (in:email), `code_repository` (links on webpages), `dockerhub`, `postman`, `gitlab_com`/`gitlab_onprem`, `git` (exposed .git) | `git_clone`, `gitdumper`, `github_workflows`, `docker_pull`, `postman_download`, `trufflehog` | Python, AGPL, very active (2026-12-06). **Best reference architecture**: an event graph of DNS_NAME → ORG_STUB → SOCIAL → CODE_REPOSITORY → FILESYSTEM → FINDING. [modules](https://www.blacklanternsecurity.com/bbot/Stable/modules/list_of_modules/) |
| Amass | Domains/ASNs, not repos | – | Go, active |
| TruffleHog | `github --org X --include-members --include-forks --include-wikis --include-repos/--exclude-repos`; object discovery | ~800+ detectors with live verification; issue/PR/gist comments | Go, AGPL, very active |
| Kingfisher (MongoDB) | `scan github --organization` | Live validation, blast-radius check, revocation | Rust, Apache, very active. [docs](https://mongodb.github.io/kingfisher/) |
| Titus (Praetorian) | – | Go port of Nosey Parker rules (~487) with validation; CLI/library/Burp | Go, active. [blog](https://www.praetorian.com/blog/titus-open-source-secret-scanner/). **Nosey Parker was archived in Feb 2026.** |
| gitleaks | – | Regex scanning of git history; rules reused by GitHound | Go, MIT, active |
| GitHound | Code-search dorking across all of GitHub | Regex + entropy scoring | Go, 2026-02 |
| GitDorker | Dorks + token rotation | – | Python, stale (2024-08) |
| gitrob | Org/member repo enumeration | Filename signatures | **Archived** 2022 |
| shhgit | Real-time event-stream watching | Signatures | Effectively dead (2025-02; its events source is now degraded) |
| github-subdomains (gwen001) | Code search for `*.domain` | – | Go, stale (2023) |
| GitFive / octosuite | Email↔account, profile OSINT | – | Python, 2025-10 / 2026-10 |
| force-push-scanner | Truffle's GH Archive force-push table | Runs TruffleHog on dangling commits | Python, 2025-07 |
| poutine / gato-x | CI/CD config and runner enumeration | Workflow vulnerability detection | Go / Python, active |

---

## 7. Rate-limit strategy

([docs](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api))

**Primary limits:**

- PATs get 5000 requests/hr each. GitHub App installations get 5000–12,500. Enterprise Cloud apps get 15,000.
- Search has its own buckets: 30/min, and 10/min for code search.
- Pool tokens from distinct *users*, because limits are per user, not per token. Respect your terms with GitHub; pooling many burner accounts risks bans.

**Secondary limits:**

- At most 100 concurrent requests.
- 900 points/min for REST (GET = 1) and 2000 points/min for GraphQL.
- 90 s of CPU per 60 s of real time.
- On a 403/429, honor `retry-after`, otherwise wait at least 60 s and back off exponentially. GitHub warns that continuing to send requests while limited can get you banned.

**GraphQL:**

- 5000 points/hr; a query costs roughly 1 point per 100 connection nodes.
- Bulk-listing `organization{repositories(first:100)}`, `membersWithRole`, and `user{repositories,gists}` for dozens of users per query is much cheaper than REST.
- Check `rateLimit{cost remaining}` in each query.

**Conditional requests:**

- Send `If-None-Match: <ETag>` or `If-Modified-Since`.
- 304 responses do not count against the primary limit (per GitHub's REST best-practices doc; the rate-limit page doesn't say so).
- Cache everything in a local key-value store keyed by URL and ETag.

**Avoid the API where you can:**

- `git clone --filter=blob:none` doesn't use the API budget.
- `.patch` URLs aren't API-limited but sit behind a WAF.

---

## Ranked: highest-yield, lowest-cost techniques for recall

1. **Org fan-out with `is_verified` check.** Name/domain variants → `/search/users type:org` → `GET /orgs/{x}` → keep where `is_verified` and `blog`/`email` match the domain, plus website/package-registry link crawl (BBOT `code_repository`). Then list all repos, forks and wikis through GraphQL. *Seconds, near-free, highest precision.*
2. **GH Archive actor query without `payload`.** Every login that pushed or opened PRs on the org's repos since 2011, plus deleted repo and branch names. *A few dollars, very high recall for employees.*
3. **GH Archive author-email query on `@domain`, data before Oct 2025.** Finds employees who commit with work email to *personal* repos. *Tens of dollars once; the best personal-repo attribution signal.*
4. **Commit metadata from org repos** (`git log` on clones, `.patch` files) → emails/logins → candidate email list → **exact `author-email:` search as an email→login oracle**, with GitFive spoofing for the rest.
5. **For each attributed user:** `/users/{u}/repos` (forks included), `/users/{u}/gists`, `.gpg`/`.keys`, and `company`-field post-filtering. *Cheap through GraphQL batching.*
6. **Sharded `/search/code` and `/search/issues`** on the domain, internal hostnames and email suffix (size/extension bisection, `NOT org:`), plus Sourcegraph stream search with `count:all` and regex. *Catches third-party, contractor and unattributed repos.*
7. **Deleted-content layer:** Truffle's free BigQuery force-push table by org, `/activity?activity_type=force_push|branch_deletion` per repo, Wayback CDX `github.com/<org>/*`, Software Heritage origin search.
8. **Ancillary surfaces:** Actions logs/artifacts (90-day window), issue/PR/gist comments, `.wiki.git`, ghcr images, Postman/Docker Hub (BBOT modules).
9. **CFOR object discovery** (`trufflehog github-experimental --object-discovery`). The yield per repo is high but it takes hours per repo, so reserve it for the top org repos that have forks.

**Main things I could not verify:**

- Whether GH Archive still marks force pushes after Oct 2025.
- The exact months in which GH Archive emails were hashed.
- Whether grep.app's API can be used programmatically, given the Vercel bot wall.
- The scope of Sourcegraph's public index.
- The terms of searchcode's new API.
- Whether GitFive's spoofing trick still works in 2026.
- Retention of the `/activity` endpoint.
- Domain-substring search on PGP keyservers.

