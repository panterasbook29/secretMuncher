# Finding a company's public code outside github.com: source survey for an automated pipeline

Scope: only public or passive sources, plus the customer's own forges that are in scope. I did not run any scans against real organizations. Notes on how sure each claim is:
- **[V]** means I checked it against a live source during this session.
- **[K]** means it comes from established practitioner knowledge but I did not re-check it in this session.
- **[U]** means it is unverified or may have changed recently. Confirm it before building on it.

## 0. Attribution model (applies to every source)

Each result should get a confidence score built from these signals, strongest first:

1. **Proof the target controls the account.** Examples: a verified domain on a GitLab or Hugging Face org, a Docker Hub verified publisher, a Maven groupId tied to the domain, a crates or npm scope whose name matches the company, a package whose `repository` or `homepage` points at the company domain.
2. **Commit or maintainer emails at `@target.com`**, taken from git log, package metadata, or PyPI `author_email`.
3. **The company domain or internal hostnames inside the content**, such as `*.corp.target.com`, internal Jira or Confluence URLs, or AWS account IDs already known from other recon.
4. **A name match** on the org or user slug. This is weak and produces many false positives for common names. Use it only as a lead for the LLM to validate.

Pass the LLM validator the signal type and the raw evidence, not only a yes/no flag.

---

## 1. Other hosted forges

**GitLab.com (highest value outside GitHub)**
- **Projects.** `GET https://gitlab.com/api/v4/projects?search=<term>&visibility=public`, plus `/api/v4/groups?search=` and `/api/v4/groups/<id>/projects?include_subgroups=true`. Anonymous access works for public projects [K]. A token raises the limits. The documented GitLab.com limits are roughly 2,000 requests/min authenticated and 500/min unauthenticated per IP [U, check docs.gitlab.com/user/gitlab_com].
- **Code search.** The Search API needs authentication for every call. The `blobs` scope "is available only when advanced search or exact code search is enabled" (Premium/Ultimate), and `commits` needs advanced search [V] (https://docs.gitlab.com/api/search/). On GitLab.com, "global search is not enabled for code, commits, and wikis" [V] (https://docs.gitlab.com/user/search/advanced_search/).
  - Consequence: you cannot grep all of gitlab.com for `target.com`.
  - Workflow: find candidate projects by name, then clone them. Optionally run project-scoped `GET /projects/:id/search?scope=blobs&search=`, which basic search supports per project [K].
  - Whether group-level `scope=blobs` works on free groups is [U].
- **Users.** `/api/v4/users?search=` returns usernames and display names. Public emails appear only if the user set one. Unauthenticated user search on gitlab.com may be restricted [U].
- **Attribution.** Group names. Commit emails, read from a clone or from `GET /projects/:id/repository/commits` (author_email). Verified-domain badges are not exposed by API for free groups [U].
- **Value: high.** Many companies, especially in the EU, keep personal or forked mirrors on GitLab. Snippets (`/explore/snippets`) are also worth checking, but there is no anonymous search API for them [K].

**Bitbucket Cloud**
- There is no public search across Bitbucket. The cross-workspace `GET /2.0/repositories` reached end of life in 2026 (Atlassian gives April 14, 2026; other sources say Feb/Mar 2026) [V] (https://community.developer.atlassian.com/t/bitbucket-cloud-announcing-end-of-life-for-cross-workspace-apis-timeline-next-steps-and-instructions-for-connect-apps/99972).
- What still works: guess workspace slugs (`target`, `targetinc`, `target-dev`, `target-it`), then call `GET https://api.bitbucket.org/2.0/repositories/<workspace>`. That lists public repos anonymously [K]. Leads also come from search dorks and from `bitbucket.org/<ws>` links found in package metadata.
- **Value: medium.** Leaks are rare but high quality, because a public Bitbucket repo is usually a mistake.

**Azure DevOps**
- Public projects live at `https://dev.azure.com/<org>/`. Guess org names, then call `GET https://dev.azure.com/<org>/_apis/projects?api-version=7.1`. Anonymous access works only if the org enabled public projects [K].
- There is no global search. Org-existence checks (the response differs for a missing org) are useful for discovery even when nothing is public [U].
- **Value: low to medium.**

**Codeberg, Gitea and Forgejo**
- Codeberg: `GET https://codeberg.org/api/v1/repos/search?q=<term>` and `/api/v1/users/search?q=`, both anonymous [K]. The same API exists on every Gitea or Forgejo instance, so the same client works against self-hosted ones (section 2).
- **Value: low on Codeberg, high on customer-hosted instances.**

**SourceForge**
- Project pages at `/projects/<name>`, plus the Allura REST API (`/rest/p/<project>`) [K]. There is no useful search by owner or email.
- Low yield. Mostly legacy installers and old vendor tooling.

**Launchpad**
- `https://api.launchpad.net/devel/projects?ws.op=search&text=<term>` and `people?ws.op=find` [K]. Bazaar and git branches appear for Ubuntu-ecosystem vendors only.
- Low yield.

**AWS CodeCommit:** not applicable. There is no public visibility, and AWS closed it to new customers in 2024 [K].

**Google Cloud Source Repositories:** not applicable. It is private only and being deprecated [K].

---

## 2. Self-hosted forges and CI/CD owned by the customer (highest yield per finding)

**Discovery**
- **Passive sources:** crt.sh (`https://crt.sh/?q=%25.target.com&output=json`, which is slow and has rate limits; certspotter is an alternative), subfinder, amass, and SecurityTrails.
- **Keyword filter on hostnames:** `git|gitlab|gitea|forgejo|code|scm|bitbucket|stash|svn|jenkins|ci|build|sonar|artifactory|nexus|repo|registry|harbor|argo|drone|teamcity|bamboo`.
- **Shodan, from the customer's netblocks or ASN:**
  - `http.title:"Sign in · GitLab"` or `http.favicon.hash:1278323681` (GitLab; check the hash) [U]
  - `http.title:"Gitea"`
  - `http.title:"Dashboard [Jenkins]"`
  - `x-jenkins` header
  - `http.title:"SonarQube"`
  - `http.title:"Artifactory"`
  - `http.title:"Nexus Repository Manager"`
- **Censys:** `services.http.response.html_title` combined with the `services.tls.certificates.leaf_data.subject.common_name: target.com` filter.
- **Favicon hashes:** compute them with mmh3 of the base64 favicon. Keep a local table and re-check it per product version.
- **Fingerprinting:** run httpx (`-title -tech-detect -favicon`) over the subdomain list.

**Anonymous enumeration once a forge is found (passive reads, within RoE)**

GitLab:
- `/explore/projects`, `GET /api/v4/projects?visibility=public` (and `internal` if sign-up gets you an account), `/api/v4/groups`, `/explore/snippets`.
- `/users/sign_up` shows whether open registration is on. Many instances still allow self-sign-up, and a signed-in user sees all `internal` projects. That is a common critical finding, but registering an account needs explicit RoE approval.
- User enumeration: `/api/v4/users?username=<u>`, and `/<username>` returns 200 or 404 [K]. Some versions leak this even when the instance is "restricted".
- `/api/v4/version` needs authentication. `/help` or the `gon` JavaScript variable usually leaks the version.

Gitea or Forgejo: `GET /api/v1/repos/search?limit=50`, `/api/v1/users/search`, `/explore/repos`, `/user/sign_up` [K].

Bitbucket Server / Data Center (Stash):
- `GET /rest/api/1.0/repos?limit=1000` and `/rest/api/1.0/projects` list anonymously when "public access" is enabled [K].
- `/rest/api/1.0/users` usually needs authentication.

Jenkins:
- `/api/json?tree=jobs[name,url]`, `/asynchPeople/`, `/script` (critical if open).
- Console output (`/job/X/lastBuild/consoleText`) often contains secrets.

SonarQube:
- `/api/projects/search` and `/api/components/search?qualifiers=TRK`.
- `/api/sources/raw?key=` returns source code anonymously when "Force user authentication" is off. Instances before 8.6 [U] allowed that by default.

Artifactory: `/artifactory/api/repositories`, `/artifactory/api/storage/<repo>?list&deep=1`.

Nexus: `/service/rest/v1/repositories`, `/service/rest/v1/search?repository=`. Anonymous read is common, and you can pull jars, npm tarballs and Docker layers to scan.

Harbor: `/api/v2.0/projects?public=true`.

**Exposed version-control metadata on web hosts**

| Probe | Path | Tool |
|---|---|---|
| Git | `/.git/HEAD` (look for `ref: refs/`), `/.git/config` | git-dumper, goop |
| Subversion | `/.svn/entries`, `/.svn/wc.db` (svn 1.7 and later) | svn-extractor, dvcs-ripper |
| Mercurial | `/.hg/requires` | dvcs-ripper |
| Bazaar | `/.bzr/README` | dvcs-ripper |
| macOS metadata | `/.DS_Store` (file listing) | ds_store_exp |
| Other | `/.env`, `/.gitlab-ci.yml`, `/Jenkinsfile`, `/.npmrc`, `/composer.json` | nuclei `exposures/` templates |

- `goop` copes with directory listing turned off better than git-dumper [K].
- Run these through nuclei with the exposure templates over the alive host list. They are cheap and high yield.

**Value: the highest of any category.** Internal code in `internal` projects and anonymous Jenkins, SonarQube or Nexus routinely yields live credentials. Effort is medium, mostly because a fingerprint library needs building.

---

## 3. Package registries

**npm**
- `GET https://registry.npmjs.org/-/v1/search?text=maintainer:<user>` supports the qualifiers `author:`, `maintainer:`, `scope:` and `keywords:`, with a maximum `size` of 250 [V] (https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md).
- Check `@target` scope existence with `scope:target`.
- The packument (`registry.npmjs.org/<pkg>`) contains `maintainers[].email` and `author.email` for each version, so you can attribute by `@target.com`.
- Tarballs at `dist.tarball` often ship `.env`, `.npmrc`, test fixtures and source maps.
- Anonymous access. **Value: high** (Forager indexes npm for a reason).

**PyPI**
- There is no maintainer search API. The legacy XML-RPC `user_packages(username)` still exists but is deprecated [U].
- Use BigQuery `bigquery-public-data.pypi.distribution_metadata`, which has `author_email`, `maintainer_email`, `home_page` and `project_urls`: `WHERE author_email LIKE '%@target.com'` [K; table name worth confirming].
- Cost: GCP billing, with about 1 TB/month free. The table is large, so select only the columns you need.
- Then fetch `https://pypi.org/pypi/<pkg>/json` and download the sdists. **Value: medium-high.**

**RubyGems**
- `GET https://rubygems.org/api/v1/owners/<handle>/gems.json` and `/api/v1/gems/<gem>/owners.json`. `/api/v1/search.json?query=` matches names only.
- Owner emails are mostly hidden. Attribute through the gemspec `authors`/`email` inside the .gem file [K]. **Value: low-medium.**

**NuGet**
- Search `https://azuresearch-usnc.nuget.org/query?q=owner:<owner>` (the `owner:` filter is [U]; check current syntax).
- `.nuspec` authors and the `repository url` field help attribution. `.nupkg` files sometimes contain appsettings.json with connection strings. **Value: medium for .NET shops.**

**Maven Central**
- `https://search.maven.org/solrsearch/select?q=g:com.target*&rows=200&wt=json` [K]. The groupId must be verified against domain ownership at publish time, so `com.target` is strong attribution.
- The newer central.sonatype.com search API exists [U].
- Scan the jars and the POM `<developers><email>`. **Value: medium.**

**Packagist**
- `https://packagist.org/search.json?q=target`, `https://packagist.org/packages/list.json?vendor=target` [K].
- The vendor name is a weak signal; confirm through the source repo URL.

**crates.io**
- `https://crates.io/api/v1/crates?q=` and `/api/v1/users/<login>`. The crawler policy requires a User-Agent and allows 1 request/s [K]. **Low.**

**Go modules**
- `https://index.golang.org/index?since=<ts>` is a feed of every module version [K]. Mirror it locally once, then grep module paths for `target.com/`, `gitlab.target.com/`, or `github.com/target`.
- Vanity import paths reveal self-hosted forges. Fetch the code with `proxy.golang.org/<mod>/@v/<ver>.zip`.
- **Medium value, low effort after the mirror is built.**

**Docker Hub**
- `GET https://hub.docker.com/v2/repositories/<namespace>/?page_size=100`, plus `/v2/search/repositories?query=` [K].
- Anonymous pulls are limited (about 100 pulls per 6 hours per IP historically, tightened in 2025 [U]).
- Scan image layers and configuration (ENV, history) with `trufflehog docker` or `skopeo` plus a custom scanner. **High value.** ENV and build-arg secrets are common.

**Quay:** `https://quay.io/api/v1/find/repositories?query=` and `/api/v1/repository?namespace=<ns>&public=true` [K].

**ghcr.io:** no global search. Enumerate through GitHub orgs (out of scope here, but link from existing GitHub recon).

**Helm / Artifact Hub**
- `https://artifacthub.io/api/v1/packages/search?ts_query_web=<term>` [K]; publisher orgs can be verified.
- Chart `values.yaml` files often hold default passwords. **Low-medium.**

**Scanning published artifacts:** every registry above hands back a tarball, jar, nupkg, gem or layer. Unpack each one into a sandbox directory and feed it to the same secret scanner as cloned repos. Keep the artifact URL and version as provenance, because older versions keep secrets that later versions removed.

---

## 4. Code-adjacent platforms

**Postman**
- Leaks here are proven at scale: TruffleHog found 1,689 live credentials in about 40k workspaces, and CloudSEK found 30k leaking workspaces [V] (https://trufflesecurity.com/blog/postman-carries-lots-of-secrets).
- Search goes through the web app's internal search endpoint (`https://www.postman.com/_api/ws/proxy`, POST `{"service":"search", ...}`) [U]. It is not an official API, results are capped at about 200 per query, and a 2026 Kingfisher post says no public search API exists [V conflict] (https://mongodb.github.io/kingfisher/blog/2026/04/29/scanning-postman-for-leaked-secrets--including-the-ones-the-ui-hides/).
- Search for the domain (`target.com`, `api.target.com`). Pull collections and environments; environments hold the secrets.
- **High value, medium effort, fragile.** Postman also removes workspaces it flags.

**Hugging Face**
- `GET https://huggingface.co/api/models?author=<org>`, `/api/spaces?author=`, `/api/datasets?author=`, plus `search=` [K].
- Orgs can show a verified domain. Spaces (Gradio/Streamlit `app.py`) often hardcode OpenAI, AWS or DB keys. Clone with git.
- A token is optional but raises limits. **High value now that teams build AI tooling.**

**Kaggle:** `kaggle kernels list --user <u> --search <term>` (API token required) [K]. Notebooks leak cloud keys. Attribution is weak (by name). **Low-medium.**

**Replit:** search runs through the GraphQL API used by the site [U]; it is behind anti-bot measures. Low value since 2023 and the end of public repls on the free tier [U].

**Glitch:** project hosting shut down in July 2025 [U]. Drop it.

**CodePen, JSFiddle, StackBlitz:** no usable API search; use dorks (`site:codepen.io "target.com"`). Leaks are mostly frontend API keys. **Low.**

**Observable:** dork only. **Low.**

**Jupyter / nbviewer:** nbviewer only renders notebooks hosted elsewhere, so cover it through GitHub, GitLab and Kaggle. Dork `site:nbviewer.org target`.

**Pastebin and similar paste sites**
- The Pastebin Scraping API (`scrape.pastebin.com/api_scraping.php`) needs a Pro lifetime account with a whitelisted IP. It delivers recent pastes only, as a live feed with no historical search [K]; its availability is [U].
- Better options: Intelligence X or Flare (section 6), which archive pastes.

**SwaggerHub:** `GET https://api.swaggerhub.com/specs?specType=ANY&query=<term>&limit=100` and `/apis/<owner>` are anonymous for public APIs [K]. Specs reveal internal hosts, auth schemes, and sometimes example tokens. **Medium.**

**Terraform Registry:** `https://registry.terraform.io/v1/modules/search?q=` and `/v1/modules/<namespace>` [K]. They link back to source repos. **Low-medium.**

**Ansible Galaxy:** `https://galaxy.ansible.com/api/v3/plugin/ansible/search/collection-versions/?namespace=` [U path]. **Low.**

**Chrome extensions and mobile apps**
- Find developer listings by domain or email on the Chrome Web Store and Google Play. Download the CRX through the `clients2.google.com/service/update2/crx` URL and APKs from APKPure or apkeep.
- Decompile with jadx and apktool, then scan. Look for hardcoded API keys, Firebase URLs and backend hosts.
- **Medium-high value, medium effort.** Treat this as its own module.

---

## 5. Search engines that index many forges at once

**grep.app**
- `GET https://grep.app/api/search?q=<term>&regexp=false`. No authentication, unpublished 429 limits [V, unofficial wrappers only].
- It indexes about 1M GitHub repos only, and favours popular ones [K]. Useful for an exact-string search on `target.com` or internal hostnames. Results are mostly github.com, but it is still a cheap catch-all.

**Sourcegraph.com**
- Still running. It searches about 2–2.8M public repos, but global searches skip unindexed code by default, and users report that low-star repos are missing [V] (https://sourcegraph.com/docs/dotcom, https://community.sourcegraph.com/t/most-public-repos-no-longer-accessible-via-code-search/641).
- Stream API: `GET https://sourcegraph.com/.api/search/stream?q=...`. An access token is recommended.
- It does index some gitlab.com and Bitbucket repos. **Medium.**

**searchcode.com**
- The original service was shut down in August 2025. The author announced a "reboot" in a new form whose current state is [U] (https://boyter.org/posts/searchcode-is-being-rebooted/).
- Treat it as optional.

**Software Heritage**
- `GET https://archive.softwareheritage.org/api/1/origin/search/<url_pattern>/?limit=1000&with_visit=true`. It does substring matching on origin URLs, paginates through the `Link` header, and reports `X-Total-Count` [V] (https://archive.softwareheritage.org/api/1/origin/search/doc/). Anonymous calls are limited (about 120/h historically [U]); a registered bearer token raises that.
- **Unique value:** it archives gitlab.com, Bitbucket, Gitea instances, SourceForge, PyPI and npm, including repos since deleted. Search for `target` in URL patterns, then fetch snapshot, revision and directory contents, or a vault "cook" tarball.
- Matching on file content is not available (only origin URLs and metadata).

**PublicWWW:** searches HTML and JavaScript source of websites (for example `"target.com" "apiKey"`). Has a paid API. It finds frontend keys and analytics IDs that tie sites together. **Low-medium.**

**Search-engine dorks through an API**
- Search providers: SerpAPI (Google, paid), Brave Search API (free tier, its own index), Bing Web Search API (Microsoft retired it in August 2025 [U]; use SerpAPI's Bing engine).
- Example dorks:
  - `site:gitlab.com "target.com"`
  - `site:bitbucket.org target`
  - `site:dev.azure.com target`
  - `site:huggingface.co target`
  - `site:postman.com target`
  - `site:pastebin.com "target.com"`
  - `site:codeberg.org`, `site:sourceforge.net`, `site:npmjs.com "@target"`
- **Medium yield, cheap.** This is the best way to find Bitbucket and Azure DevOps workspaces you could not guess.

---

## 6. Commercial and threat-intelligence sources

**Flare**
- Indexes GitHub (`driller_github`) as well as pastes, stealer logs and forums. Query through the Flare API with the tenant's identifiers.
- It is already part of the team's dark web workflow, so reuse it. Coverage of forges other than GitHub is [U].

**Forager (Truffle Security)**
- Search by domain. Covers GitHub and npm, and shows only live, verified secrets [V] (https://trufflesecurity.com/blog/introducing-forager).
- Results are redacted unless you authenticate with an email at the target domain, so it is of limited use for third-party pentesting unless the customer logs in. Commercial.

**GitGuardian**
- Public monitoring scans every public GitHub commit (and some gists). The free "Have I Been Exposed" lookup takes a secret's hash [K].
- An org-perimeter view requires the customer's own account. Not useful for discovery by third parties.

**Intelligence X**
- `https://2.intelx.io/intelligent/search` (API key, paid tiers; the free tier is very limited).
- Strongest archive of pastes and leaks, and searchable by domain and email. **High value for pastes and dumps.**

**LeakIX**
- `GET https://leakix.net/api/subdomains/<domain>` and `/search?scope=leak&q=+host:"target.com"` (API key, free tier) [K].
- Has plugins that detect exposed `.git`, `.env` and Jenkins/GitLab instances. **High value for section 2 targets.**

**Grayhat Warfare**
- Covers open S3, Azure and GCP buckets and file listings, not repos. Searching by keyword can turn up source zips or `.git` folders in buckets.
- API key, paid. That belongs to a separate public-documents workflow.

**Shodan**
- Fingerprints self-hosted forges (section 2) and finds exposed `.git` through `http.html:"ref: refs/heads"` [U].
- Paid API (membership or credits). **High value as a discovery feed for section 2.**

---

## Ranked summary

| # | Source | Method | Attribution signal | Auth/cost | Expected yield | Effort |
|---|---|---|---|---|---|---|
| 1 | Customer self-hosted forges/CI (GitLab, Gitea, Bitbucket DC, Jenkins, Sonar, Nexus/Artifactory) | crt.sh/subfinder → httpx/Shodan/Censys fingerprint → anonymous API listing | Asset is in scope or on target domain (definitive) | Free–Shodan/Censys paid | Very high | Medium |
| 2 | Exposed `.git` / `.svn` / `.hg` / `.DS_Store` on web hosts | nuclei exposures + goop/git-dumper on alive hosts | On target domain | Free | High | Low |
| 3 | GitLab.com | `/api/v4/projects?search=`, groups; clone; per-project search | Group name, commit emails | Free; token advised | High | Low-Med |
| 4 | Docker Hub / Quay images | Namespace listing → pull → scan layers, ENV and history | Namespace, verified publisher, labels | Free; pull limits | High | Medium |
| 5 | npm | `/-/v1/search?text=maintainer:`/`scope:` → packuments → tarballs | Maintainer emails `@target.com`, scope | Free | Med-High | Low |
| 6 | Postman public workspaces | Internal search endpoint plus dorks → collections/environments | Domain in request URLs | Free; unofficial API | High (when hit) | Medium, fragile |
| 7 | Hugging Face | `/api/{models,spaces,datasets}?author=` → git clone | Org (verified domain), content | Free | Med-High | Low |
| 8 | Software Heritage | `/api/1/origin/search/<pattern>/` → snapshot/vault | Origin URL, commit emails | Free; token for rate | Medium (catches deleted repos) | Medium |
| 9 | Search dorks (SerpAPI/Brave) | `site:` dorks across forges and paste sites | Domain string | Paid per query | Medium | Low |
| 10 | LeakIX / Intelligence X / Flare | Domain queries | Domain/email | Paid / API key | Medium-High (pastes, leaks) | Low |
| 11 | PyPI (BigQuery) | `distribution_metadata` email LIKE `%@target.com` → sdists | author/maintainer email | GCP (free tier) | Medium | Low-Med |
| 12 | Mobile apps / Chrome extensions | Developer listing → APK/CRX → jadx → scan | Developer email/domain | Free | Medium-High | Medium |
| 13 | Go module index | Mirror `index.golang.org`, grep paths | Vanity domain in module path | Free | Medium (also reveals forges) | Low |
| 14 | Maven Central / NuGet | groupId `com.target` / owner search → scan artifacts | Verified groupId, nuspec/POM | Free | Medium | Low |
| 15 | Sourcegraph.com / grep.app | Exact-string search for domain and internal hosts | Content match | Free / token | Low-Med (GitHub-heavy) | Low |
| 16 | Bitbucket Cloud | Guess slugs → `/2.0/repositories/<ws>` | Workspace name, commit emails | Free | Low-Med | Low |
| 17 | SwaggerHub | `/specs?query=` | Hosts in spec | Free | Low-Med | Low |
| 18 | Azure DevOps public | Guess org names → `_apis/projects` | Org name | Free | Low | Low |
| 19 | Codeberg / RubyGems / Packagist / crates / Artifact Hub / Terraform / Galaxy | Native search APIs | Name / author metadata | Free | Low | Low each |
| 20 | Forager / GitGuardian | Domain lookup (needs customer login for detail) | Verified secrets by domain | Commercial | High if customer participates; else minimal | Low |
| 21 | Kaggle, Replit, CodePen, JSFiddle, StackBlitz, Observable, SourceForge, Launchpad | Dorks / CLI | Name only (weak) | Free | Low | Low |
| — | CodeCommit, Google Cloud Source, Glitch | Not applicable (private, deprecated, or shut down) | — | — | — | — |

## Implementation notes for the pipeline

- **Architecture.** Each source is a plugin that emits a common record: `{source, url, clone_or_artifact_url, attribution:[{type, evidence, weight}], discovered_via}`. Fetchers download into one isolated directory per artifact. A single scanner (the existing `scanner.py` or trufflehog) runs over the result, and the LLM validates the attribution plus the secrets.
- **Seeds.** Start from three seed sets: the domain list, name variants (slugs like `target`, `target-inc`, `targetcorp`), and the emails and usernames harvested from earlier stages. Feed the commit emails, usernames and vanity hostnames found in stages 3 and 5 back into the seeds for a second pass; this is where most of the new hits come from.
- **Order of operations.** Do the passive, free and high-yield items first (rows 1–5, 7, 13). Put Postman and the paid threat-intel sources behind flags.
- **RoE gates.** Creating an account on a self-hosted forge (the open sign-up check) and pulling large artifact stores need explicit permission in the Rules of Engagement. Leave them off by default.

## Sources
- https://docs.gitlab.com/api/search/
- https://docs.gitlab.com/user/search/advanced_search/
- https://community.developer.atlassian.com/t/bitbucket-cloud-announcing-end-of-life-for-cross-workspace-apis-timeline-next-steps-and-instructions-for-connect-apps/99972
- https://archive.softwareheritage.org/api/1/origin/search/doc/
- https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md
- https://sourcegraph.com/docs/dotcom
- https://community.sourcegraph.com/t/most-public-repos-no-longer-accessible-via-code-search/641
- https://boyter.org/posts/searchcode-is-being-rebooted/
- https://docs.rs/crate/grepapp_haystack/latest/source/src/client.rs (unofficial grep.app API description)
- https://trufflesecurity.com/blog/introducing-forager
- https://trufflesecurity.com/blog/postman-carries-lots-of-secrets
- https://mongodb.github.io/kingfisher/blog/2026/04/29/scanning-postman-for-leaked-secrets--including-the-ones-the-ui-hides/
- https://www.scworld.com/brief/data-exposed-by-over-30k-postman-workspace-instances

**Items marked [U] to confirm before implementation:**
- GitLab.com rate limits and whether anonymous user search works.
- Group-level `scope=blobs` on free GitLab tiers.
- The internal Postman search endpoint.
- The PyPI BigQuery table name.
- The NuGet `owner:` filter.
- Docker Hub's 2025 pull limits.
- The Bing API retirement.
- The Glitch and Replit shutdowns.
- Software Heritage anonymous rate limits.
- The Shodan and favicon hashes.
- The current state of searchcode.
