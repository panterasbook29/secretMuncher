# People layer and identity resolution for company-to-employee-to-code-account OSINT (status as of Dec 2026)

**How this was checked:** I read documentation and web search results only. I ran no enumeration against any company or person. Anything marked **[V]** I confirmed in a 2025–2026 source during this session (sources at the end). Anything marked **[U]** comes from prior knowledge or a single weak source, so re-check it before you build on it.

---

## 1. Finding the company's social accounts from a name or domain

| Source | How | Cost | Notes |
|---|---|---|---|
| **Wikidata SPARQL** (best first hop) | Match on `P856` (official website) = domain. Then read `P4264` LinkedIn company ID, `P2002` X username, `P2013` Facebook, `P2003` Instagram, `P2397` YouTube channel, `P2037` GitHub username, `P4033` Mastodon address. A Bluesky property also exists **[U]**. | Free, CC0 | Clean, structured and safe under ToS. Coverage is good for mid-size and large companies and poor for SMBs. |
| **Footer / homepage crawl** | Fetch `/`, `/about`, `/careers`, `/team`, `/contact`. Regex for linkedin.com/company, x.com, twitter.com, github.com, medium.com, bsky.app, `rel="me"` links, and JSON-LD `Organization.sameAs`. | Free | Highest precision, because the company itself publishes these links. Also follow `engineering.`/`tech.`/`blog.` subdomains and Medium publications. |
| **Google Knowledge Graph Search API** | `kgsearch.googleapis.com/v1/entities:search` | Free quota | Google calls it "legacy" and has a migration guide to the Enterprise Knowledge Graph API (Basic/Advanced editions). I found no sunset date **[V]**. It returns only a name, `url` and `detailedDescription`, with few social links. Low value. |
| **Crunchbase API** | Organization entity returns LinkedIn, X and Facebook URLs. | Paid; enterprise API is pricey **[U]** | Optional. Wikidata plus the footer crawl covers most of it. |
| **Search-engine dorks** | `site:linkedin.com/company "<name>"`, `site:github.com "<domain>"`, `site:medium.com "<name> engineering"` | See search APIs (§2) | Useful when the company has rebranded or holds several brands. |

For GitHub and GitLab orgs, the existing org-enumeration research applies. The only extra step is to feed in org handles the crawl found.

## 2. Listing employees in 2026

### LinkedIn: what still works

- **Scraping APIs have collapsed.** LinkedIn sued Proxycurl in January 2025. Proxycurl shut down on July 4, 2025, and the settlement required it to delete the LinkedIn data **[V]**. LinkedIn then sued ProAPIs in October 2025 (N.D. Cal. 3:25-cv-08393) over fake-account scraping mills **[V]**. It removed the LinkedIn company pages of Apollo.io and Seamless.ai in March 2025; Apollo's page was reportedly restored later **[V]**. One weak source says ScrapIn merged into Reverse Contact in March 2026 **[U]**.
- **Takeaway:** any vendor that logs in to LinkedIn with real or fake accounts carries legal and reputational risk for the testing company by association. Treat them as last-resort and contract-reviewed.
- **Logged-out search-engine dorking is still the workhorse.** It never touches LinkedIn and never creates a profile-view event. Example: `site:linkedin.com/in "<Company>" ("engineer" OR "devops" OR "sre" OR "developer" OR "data")`. Search result titles follow the pattern "Name – Title – Company | LinkedIn".
  - **CrossLinked** (m8sec) does exactly this with Google and Bing scraping plus name-format templating. Its last push was November 2024 and it is on PyPI **[V]**. Bing dorks still work through the scraper path, but its direct HTML scraping of search engines breaks often. Re-implement the logic on a paid SERP API instead.
  - **linkedin2username** needs a logged-in LinkedIn session. That breaks the ToS and risks a ban **[U]**. Avoid it in an automated tool.
  - **InSpy** is unmaintained **[U]**. Skip it.
  - **theHarvester** still lists `linkedin`/`linkedin_links` sources in some copies **[U]**. Its main value is email and host harvesting, not people.

### Search APIs for dorking

| API | Status (Dec 2026) | Cost |
|---|---|---|
| Bing Web Search API | **Retired 11 Aug 2025** (several sources agree; one outlier says 2026) **[V]** | — |
| Google Custom Search JSON API | **Closed to new customers. Shuts down 1 Jan 2027.** Successors are Vertex AI Search (≤50 sites) or the partner-only full-web product **[V]** | Do not build on it |
| **Brave Search API** | Active, independent index **[V]** | $5 per 1k requests, 50 QPS, monthly free credit ($5–20; the page contradicts itself). **Storing results needs a custom plan.** That matters for an evidence archive. |
| **SerpApi** (scrapes Google, Bing and others) | Active **[V]** | Free 250/mo. $25 for 1k. $75 for 5k. $150 for 15k. Includes a "Legal US Shield" |
| Alternatives | Serper, Exa, Tavily, You.com **[U]** | Similar per-1k pricing |

### Commercial people-data vendors (role filters, current employer)

| Vendor | Notes |
|---|---|
| **People Data Labs** | Person Search by `job_company_website`, `job_title_role=engineering`. Data is pre-aggregated, so no live LinkedIn access per query. Pay per record, roughly $0.20–0.30 at low volume **[U]**. Best structured option. Records often include `github_url`/`github_username`, which shortcuts §4. |
| **Coresignal** | Bulk and API employee datasets **[U]** |
| **Bright Data** | Has a LinkedIn dataset/scraper product **[V – docs exist]**. Won *Meta v. Bright Data* (2024) on logged-out scraping **[U]**. Still a ToS-grey area for LinkedIn. |
| **Apollo / RocketReach** | Email plus title, usable through the API **[U]** |
| **Hunter.io Domain Search** | Returns emails with `first_name`, `last_name`, `position`, `department` (filter `department=it,engineering`), plus `sources[]` URLs. Free tier is 50 credits/mo. Starter is about $49/mo, or $34/mo billed yearly. A separate API-only "Data Platform" exists **[V]**. |

### Sources outside LinkedIn (often more useful for engineers)

- **ATS job boards (public, no auth) [V]**
  - Greenhouse: `boards-api.greenhouse.io/v1/boards/{token}/jobs?content=true`
  - Lever: `api.lever.co/v0/postings/{slug}?mode=json` (US and EU hosts)
  - Ashby: `api.ashbyhq.com/posting-api/job-board/{name}`
  - These give the tech stack, internal tool names and sometimes hiring-manager names. Guess the token from the company slug.
- **GitHub org public members:** already covered by the existing org-enumeration research. Also check commit authors on the org's public repos who use `@company.com` emails.
- **Bluesky:** `public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q=<company>` is unauthenticated, limit ≤100 with a cursor **[V]**. It searches names, handles and bios. Also check handles on the company's own domain (`*.company.com`).
- **Mastodon:** `GET /api/v2/search?type=accounts&q=` per instance (needs auth on many instances) **[U]**. Coverage is fragmented. Low yield.
- **X:** API billing is pay-per-use credits since February 2026, with no published per-search price and a 3M post-read cap **[V]**. `users/search` access and cost need checking in console.x.com **[U]**. Cheaper: run the dork `site:x.com "<company>" engineer` through SerpApi or Brave.
- **Conference talks:** Sessionize speaker pages, YouTube Data API (`search.list`, free quota), Speaker Deck and SlideShare dorks. Speakers usually link their GitHub.
- **Research and patents:** OpenAlex `institutions` → `authors` (free, no key) **[U]**, Semantic Scholar author API, ORCID public API (`/search?q=affiliation-org-name:`), Google Patents (dork or BigQuery `patents-public-data`) for inventor names plus assignee.
- **Company site:** team/about pages, plus engineering blog author bylines (author pages often link to GitHub).
- **Other:** meetup.com organizers (light), Keybase (`keybase.io/_/api/1.0/user/lookup.json?github=`) — the service has been largely dormant since 2020 but historic proofs are still valuable **[U]**. Stack Overflow Jobs is dead (2022) **[U]**.

## 3. Inferring and checking email formats

- **Passive (preferred):**
  - Hunter `email-count` / `domain-search` returns a `pattern` field such as `{first}.{last}` with confidence **[V for plan structure]**.
  - BBOT's `emailformat`, `skymem`, `pgp` and `hunterio` modules **[V]**.
  - Commit author emails from the org's repos.
  - PGP keyservers (`keys.openpgp.org` by domain).
  - Phonebook.cz is now tied to an Intelligence X account and was largely paywalled. Its status is unclear; one data point is a traffic drop **[U]**.
- **Permutations:** `{f}{last}`, `{first}.{last}`, `{first}_{last}`, `{first}{l}`, `{last}{f}`. Strip diacritics (José → jose) and handle hyphenated or multi-part surnames.
- **Active verification (scope-gated, off by default):**
  - SMTP `RCPT TO` hits the customer's MX directly. It is noisy, gets logged, and catch-all domains make it useless. Avoid it.
  - M365 **GetCredentialType** (`login.microsoftonline.com/common/GetCredentialType`, `IfExistsResult` 0 = exists): still usable in 2026 per tooling released June 2026, with rate limiting on bursts of non-existent accounts **[V]**. It touches Microsoft, not the customer, and creates no sign-in log, but it is still active probing. Label it "active-lite" and require RoE approval.
  - OneDrive URL enumeration (`<tenant>-my.sharepoint.com/personal/<user>_<domain>/`) is similar. Microsoft calls it low risk **[V]**. Reuse an existing OneDrive enumeration tool rather than re-implementing it.
- **Breach data:** HIBP domain search only works after you verify control of the domain (DNS or email). In March 2026 its plans became Core, Pro and High RPM; Pro adds API domain verification for MSPs **[V]**. So HIBP needs the customer to cooperate or add a DNS TXT record. Alternatives are Flare, DeHashed and IntelX, under the contract.

## 4. Resolving a person to their code accounts

**Candidate generation**

- Usernames from the name: `jdoe`, `johndoe`, `john-doe`, `doej`, `johnd`, plus digit suffixes (cap ~20 per person).
- Add any handles seen on X, Bluesky, Medium or talks.
- The email local-part is a strong candidate.

**GitHub (highest value)**

- `GET /search/users?q=fullname:"John Doe"` plus `location:`. Also search `"<company>" in:bio` / `in:company`.
- `GET /users/{u}` gives the `company`, `blog`, `twitter_username`, `email`, `bio` and `location` fields.
- `GET /users/{u}/social_accounts` is public and unauthenticated and returns LinkedIn, X, Mastodon and Bluesky links **[V]**. A LinkedIn URL there that matches the employee is near-proof.
- **Email → GitHub:**
  - Commit search `author-email:jdoe@company.com` (needs auth; rate-limited) **[U on qualifier stability]**.
  - **GitFive's** spoofed-commit trick: push a commit authored as the email to your own repo and see which account GitHub attributes it to. Its last push was February 2025, it requires a burner GitHub login, and it supports Python 3.13 **[V]**. It is passive towards the target, but it does create commits on GitHub under the tester's own burner account.
  - `.patch` on any commit exposes the author email.
- Private-noreply emails (`ID+user@users.noreply.github.com`) map directly to a user.

**Other platforms**

| Platform | Lookup |
|---|---|
| GitLab | `GET /api/v4/users?username=` and `?search=`; `/users/:id` includes linkedin, twitter, website_url **[U]** |
| Hugging Face | `huggingface.co/api/users/{u}/overview`, and org members via `/api/organizations/{org}/members` **[U]** |
| npm | Packument `registry.npmjs.org/{pkg}` → `maintainers[].email`. Search `registry.npmjs.org/-/v1/search?text=maintainer:{u}` |
| PyPI | `pypi.org/pypi/{pkg}/json` → `author_email` / `maintainer_email` (search for packages naming the company domain) |
| Docker Hub | `hub.docker.com/v2/users/{u}/` and `/v2/repositories/{u}/` **[U]** |
| Stack Exchange | `api.stackexchange.com/2.3/users?inname=John%20Doe&site=stackoverflow` gives location, website and about. Free with a key at 10k/day **[U]** |
| Kaggle, dev.to, Medium | dev.to `/api/users/by_username?url=` **[U]**; Medium only through profile pages or RSS (`medium.com/feed/@u`) |
| Gravatar | v3 API uses **SHA256** of the lowercased, trimmed email (MD5 is deprecated in the v3 docs): `api.gravatar.com/v3/profiles/{sha256}`. Profiles resolve only for the primary email, and full profiles need a bearer token **[V]**. The hash of a guessed corporate email can reveal linked accounts and verified URLs. |

**Username-existence checkers**

- Maigret (claims few false positives; anecdotal reports disagree) **[V]**
- Sherlock (ongoing false-positive issues in its tracker) **[V]**
- WhatsMyName (JSON data that other tools reuse; results still need manual confirmation) **[V]**
- social-analyzer **[U maintenance]**

Use these only for **corroboration**. A bare username hit on a common handle is near-zero evidence. Borrow WhatsMyName's `wmn-data.json` and run your own checks against just the ~15 code platforms with strict positive and negative markers.

**Avatar matching:** pHash/dHash the LinkedIn or X photo against the GitHub avatar (Hamming distance ≤ 6–8 = match). Watch out for default avatars, identicons and company-logo avatars.

**Cross-links:** a personal website's `rel="me"`, GitHub `blog`, the LinkedIn "Contact info" website (visible only when logged in, so skip it), Keybase proofs, and a bio or README naming the employer.

## 5. Frameworks worth borrowing from

| Tool | Use | Passive / active | Status |
|---|---|---|---|
| **BBOT** (Black Lantern) | `email-enum` modules (emailformat, hunterio, pgp, skymem, dehashed); modular event graph. Good engine to embed or model on. | Mostly passive | Active 2.x **[V for modules; current list U]** |
| **SpiderFoot** | Many account and name modules (`sfp_accounts` uses WhatsMyName data) | Mixed | Open-source repo has had little activity since the Intel 471 acquisition **[U]**. Borrow ideas, don't depend on it. |
| **theHarvester** | Emails and hosts from many sources | Passive | Maintained **[U]** |
| **recon-ng** | Contacts schema and profiler modules | Passive | Slow maintenance **[U]** |
| **Maltego** | Transforms (Social Links, PDL, etc.) | Passive | Commercial; not suited to headless automation |
| **holehe** | Email→site registration through password-reset / sign-up oracles | **Active against third parties**, may trigger emails or alerts to the employee | Stale **[U]**. Avoid by default. |
| **GHunt** | Google account from email | Uses your Google session; passive towards the target | **[U]** |
| **Epieos / OSINT Industries** | Commercial email→accounts | They query third parties on your behalf | Paid **[U]** |
| **Blackbird** | Username/email checker (WhatsMyName-based) | Passive-ish | **[U]** |
| **GitFive** | GitHub deep profile, email→user | Passive towards the target | Feb 2025 **[V]** |

## 6. Legal, ethics and OPSEC guardrails

- **Legal basis:** the customer contract and RoE should name employee OSINT explicitly. Under GDPR, the testing company is usually a processor (Art. 28 DPA) and the customer is the controller relying on legitimate interest (Art. 6(1)(f)) for security testing. Keep a short legitimate-interests assessment on file. Also consider UK GDPR, CCPA/CPRA and works-council rules in DE/FR/NL **[U, general knowledge]**.
- **Data minimisation (Art. 5(1)(c)):**
  - Collect only name, role, work email and code-platform handles.
  - Never store special-category data (Art. 9: health, religion, politics, sexuality) or family, home address or personal phone.
  - Store hashes of personal emails unless they are needed.
  - Drop non-technical staff after the role filter unless the RoE covers social engineering.
- **Retention:** keep the people DB per engagement, encrypted, purged at engagement end plus N days (match company policy). Findings should reference account handles rather than full person dossiers.
- **Personal accounts:** an employee's personal GitHub is in scope only for **company** assets (company secrets or internal hostnames). Report the secret, not the person's private life. Keep the AI agent's prompt scoped to company-identifying indicators.
- **ToS and legal risk:**
  - LinkedIn's User Agreement bans scraping. *hiQ v. LinkedIn* ended with hiQ liable for breach of contract (2022) **[U]**.
  - So: no logged-in LinkedIn automation, no fake accounts, no vendors known for fake-account mills (see Proxycurl and ProAPIs).
  - Logged-out SERP data is the defensible path.
  - Brave's standard plan forbids storing results; budget for a custom plan or keep only derived facts.
- **OPSEC:**
  - A logged-in LinkedIn profile view shows the viewer to the employee, so use SERP snippets only.
  - Never fork, star or follow target accounts, open issues on their repos, or trigger password resets (holehe).
  - SMTP RCPT probing hits customer logs. M365/OneDrive enumeration is lower-touch but still active, so gate it behind an RoE flag.
  - GitHub API calls are invisible to the target. Use a dedicated token.
  - Rate-limit and use registered egress so deconfliction stays accurate.

---

## Ranked pipeline

| # | Stage | Best sources / tools | Cost | Expected yield |
|---|---|---|---|---|
| 1 | Company identity and social links | Footer/JSON-LD crawl → Wikidata SPARQL → dorks | Free | ~90% of official handles for mid/large orgs |
| 2 | Org code footprint (hand-off) | Existing GitHub/GitLab/HF org enumeration plus org commit-author emails | Free | Seeds for step 4 plus the email format |
| 3 | Employee names and titles | (a) SERP dorks through SerpApi or Brave, CrossLinked logic re-implemented; (b) PDL Person Search with an engineering filter; (c) Hunter domain-search with an IT/engineering department filter; (d) Bluesky searchActors, talks, OpenAlex/ORCID, patents, blog bylines | SerpApi $25–150/mo; Brave ~$5/1k; PDL ~$0.2+/record **[U]**; Hunter $34–49/mo | 30–70% of LinkedIn-visible technical staff from SERP. PDL often 60%+ for US/EU companies. |
| 4 | Email format | Hunter pattern, commit emails, BBOT emailformat/pgp/skymem | Free–Hunter plan | Format right for >80% of domains |
| 5 | (Optional, RoE-gated) email validation | GetCredentialType / OneDrive enum (existing tool) | Free | Confirms valid UPNs. Active-lite. |
| 6 | Person → GitHub | social_accounts, fullname/location search, email→user (GitFive-style), PDL `github_username`, bio/company field | Free (API token) | Highest-yield step. ~20–40% of engineers resolved with high confidence **[estimate]** |
| 7 | Person → other code platforms | GitLab, HF, npm, PyPI, Docker Hub, Stack Exchange, dev.to APIs; strict WhatsMyName-style checks; Gravatar SHA256 | Free | Corroboration plus extra repos and packages |
| 8 | Scoring and dedup | Table below; avatar pHash | Free | Cuts false positives on common names |
| 9 | Hand to AI agent | Accounts with score ≥ threshold, plus company indicators (domains, internal hostnames from job ads, product names) | LLM cost | Focused repo, gist and package secret hunting |

## Proposed person↔account match score

Add up the evidence points. **≥ 8 = confirmed** (auto-feed to the agent). **5–7 = probable** (feed with a "verify" flag). **< 5 = discard.** Hard-cap at 4 when only "name/username" style signals are present.

| Evidence | Points |
|---|---|
| Account lists a link to the person's verified LinkedIn/X/site (GitHub social_accounts, GitLab profile, bio URL), or a Keybase proof | +8 |
| Commit or package author email = person's corporate email (or a noreply ID resolved from it) | +8 |
| Personal site linked from the company or talk page `rel=me` → account | +6 |
| Account is a public member of the company org / commits to org repos | +5 |
| `company` / bio names the employer (or a former employer that matches their history) | +4 |
| Avatar pHash match to the LinkedIn/X/talk photo (non-default) | +4 |
| Gravatar hash of the guessed corporate email resolves to the same profile | +4 |
| Exact full-name match (diacritics-normalised) | +2 (rare name) / +1 (common name: top-5k given × surname frequency) |
| Location matches (city/metro) | +1 |
| Username = a permutation of the name or email local-part | +1 (+2 if the local-part matches exactly) |
| Tech stack overlap with job postings / title (e.g. Terraform for an SRE) | +1 |
| Contradiction: different stated employer now, different country, or the account's activity predates the person's career by years | −4 each |
| Name-only hit on a very common name with no other signal | cap total at 3 |

**False-positive traps:**

- Common names (use name-frequency weighting).
- Namesakes at the same large employer.
- Bots and org-owned accounts.
- Default avatars, and logo avatars that match the company rather than the person.
- Username-checker sites that return 200 for any username.
- Former employees, who are still useful for leaks but should be tagged with dates.
- Contractors who use the company domain.
- Shared-family or reused handles across unrelated people.

---

## Sources

- Proxycurl lawsuit and shutdown: https://news.linkedin.com/2025/linkedin-takes-legal-action-to-defend-member-privacy ; https://news.linkedin.com/2025/LinkedInWinsLegalBattleToProtectMemberData ; https://nubela.co/blog/goodbye-proxycurl/ ; https://www.socialmediatoday.com/news/linkedin-wins-legal-case-data-scrapers-proxycurl/756101/
- ProAPIs suit: https://www.scworld.com/brief/proapis-sued-by-linkedin-over-alleged-massive-data-scraping-operation ; https://therecord.media/linkedin-sues-data-scraping-company
- Apollo/Seamless page removal: https://martech.org/a-pair-of-lead-gen-providers-have-disappeared-from-linkedin/ ; https://www.leadgenius.com/resources/linkedins-b2b-data-crackdown-what-changed-by-2026
- ScrapIn status (weak source): https://pipeline.zoominfo.com/sales/scrapin-review
- Google CSE shutdown: https://developers.google.com/custom-search/v1/overview ; https://heise.de/-11152411 ; https://brave.com/learn/google-api-shutdown/
- Bing API retirement: https://www.neowin.net/news/microsoft-pulls-plug-on-bing-search-apis/
- Brave pricing: https://brave.com/search/api/
- SerpApi pricing: https://serpapi.com/pricing
- X API pay-per-use: https://docs.x.com/x-api/getting-started/pricing ; https://techcrunch.com/2025/10/21/x-is-testing-a-pay-per-use-pricing-model-for-its-api/
- Knowledge Graph migration: https://docs.cloud.google.com/enterprise-knowledge-graph/docs/migrate
- Hunter pricing: https://hunter.io/pricing
- HIBP: https://haveibeenpwned.com/API/v3 ; https://haveibeenpwned.com/subscription ; https://www.troyhunt.com/passkeys-k-anonymity-searches-massive-speed-enhancements-bulk-domain-verification-api/
- GetCredentialType / OneDrive enumeration: https://www.redfoxsec.com/blog/azure-ad-enumeration-from-an-external-attacker-perspective ; https://www.varonis.com/blog/ws-trust-autologon-endpoint ; https://windowsreport.com/hackers-can-extract-usernames-from-onedrive-urls-but-microsoft-calls-it-low-risk/
- GitHub social accounts API: https://docs.github.com/en/rest/users/social-accounts
- Gravatar v3 hashing: https://docs.gravatar.com/avatars/hash/ ; https://docs.gravatar.com/rest/api-data-specifications/
- Bluesky searchActors: https://docs.bsky.app/docs/api/app-bsky-actor-search-actors
- ATS endpoints (via third-party listing): https://apify.com/retrainmap/ats-jobs.md
- CrossLinked: https://awesome.ecosyste.ms/projects/github.com%2Fm8sec%2FCrossLinked
- GitFive: https://pypi.org/project/gitfive ; https://awesome.ecosyste.ms/projects/github.com%2Fmxrch%2FGitFive
- Maigret / Sherlock / WhatsMyName: https://maigret.readthedocs.io/en/latest/philosophy.html ; https://github.com/sherlock-project/sherlock/issues ; https://bellingcat.gitbook.io/toolkit/more/all-tools/whats-my-name
- BBOT: https://github.com/blacklanternsecurity/bbot/

**Not verified this session:** PDL, Coresignal and RocketReach pricing; the Mastodon search auth behaviour; SpiderFoot, holehe and social-analyzer maintenance; GitLab, Hugging Face, Docker Hub and dev.to endpoint details; Wikidata property IDs beyond the common ones; current GitHub commit-search `author-email` behaviour; hiQ and Meta v. Bright Data outcomes (general knowledge); and Phonebook.cz status.
