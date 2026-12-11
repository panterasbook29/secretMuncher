package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/forge"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/keys"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Identity points: how sure we are that a person and an account are the same
// human (stored in the match table, scored per pair). See docs/PLAN.md stage 4.
const (
	MLinkBack        = 8 // account links to the person's LinkedIn/X profile
	MWorkEmail       = 8 // the account committed with, or publicly shows, the person's work email
	MFromProfile     = 8 // the person record was created from this account's own profile
	MGravatar        = 8 // Gravatar of the person's known work email verifies the account
	MGPGEmail        = 6 // a GPG key on the account carries the work email (UIDs are self-asserted)
	MEmployer        = 4 // account profile names the employer
	MGuessedEmail    = 4 // the account used, or Gravatar verifies, a guessed work address
	MNameRare        = 2
	MNameCommon      = 1
	MUsernameName    = 1 // login is a permutation of the name
	MUsernameLocal   = 2 // login equals the work email local part
	MSameUsername    = 2 // same login as the person's confirmed GitHub account
	NameOnlyMatchCap = 3
)

// Account affiliation points (on the account entity: does it belong to someone at the company).
const (
	PtsProfileCompany      = 4  // profile company field names the company or its org
	PtsProfileOtherCompany = -2 // names some other employer
	PtsBioMentions         = 2
	PtsPublicCompanyEmail  = 8 // GitHub only shows verified addresses as the public email
	PtsCommitsCompanyEmail = 8 // commit search: authored with an @company address
	PtsGPGCompanyEmail     = 4
	PtsEmployeeCommitRepo  = 2 // a repo an employee committed to with a work email
	PtsAddressSeen         = 5 // a guessed address shows up in public data, so it exists
)

// nameOnly features cannot push a pair above NameOnlyMatchCap on their own.
var nameOnly = map[string]bool{
	"name_exact": true, "username_matches_name": true, "username_is_email_local": true, "same_username_other_platform": true,
}

// PairScore scores one person/account pair from its match rows.
func PairScore(ms []store.Match) (float64, []string) {
	best := map[string]float64{}
	for _, m := range ms {
		if v, ok := best[m.Feature]; !ok || m.Points > v {
			best[m.Feature] = m.Points
		}
	}
	total, onlyNames := 0.0, true
	var fs []string
	for f, p := range best {
		total += p
		fs = append(fs, f)
		if !nameOnly[f] {
			onlyNames = false
		}
	}
	if onlyNames && total > NameOnlyMatchCap {
		total = NameOnlyMatchCap
	}
	return total, sortedStrings(fs)
}

func sortedStrings(s []string) []string {
	out := append([]string(nil), s...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// companyOrgs returns the logins of company code orgs on a platform (probable or better).
func companyOrgs(env *engine.Env, platform string) map[string]bool {
	out := map[string]bool{}
	orgs, _ := env.Store.Entities(KOrg)
	for _, o := range orgs {
		if o.Platform == platform && o.Points >= engine.Probable {
			out[o.Key] = true
		}
	}
	return out
}

var reSplitEmployer = regexp.MustCompile(`\s*(?:,|\||/|&|\band\b|;)\s*`)
var reAtHandle = regexp.MustCompile(`@([A-Za-z0-9][A-Za-z0-9-]*)`)

// Employer reports whether a free-text employer field names the company (by name
// or by @org handle) and whether it names something else instead.
func Employer(company string, orgs map[string]bool, field string) (ours, other bool) {
	return EmployerOf(EmployerInput{Company: company, Orgs: orgs, Field: field})
}

// EmployerInput is a free-text employer field (profile company or bio) and
// what is known about the account holding it.
type EmployerInput struct {
	Company string
	Domains []string        // seed domains: their first label is a company token
	Orgs    map[string]bool // company org handles
	Field   string
	Bio     bool // the field is a bio, not a company field
	// Corroborated: the account already has an independent company tie, so a
	// weak token (the acronym) in the field can be trusted.
	Corroborated bool
}

var reNotEmployee = regexp.MustCompile(`(?i)\b(student|course|class|training|bootcamp|grad(uate)?|alumni|alumnus|certified|fan)\b`)

// EmployerOf is Employer with company-name tokens: "SRIS" or "InternAdmin-SRIS"
// names Stone Ridge Information Security. A strong variant in a company field
// is ours; a weak one (an acronym) or any variant in a bio only counts when the
// account is corroborated and the field does not read like a student or fan.
// A field holding a company token is never "another employer".
func EmployerOf(in EmployerInput) (ours, other bool) {
	field := strings.TrimSpace(in.Field)
	if field == "" {
		return false, false
	}
	for _, m := range reAtHandle.FindAllStringSubmatch(field, -1) {
		if in.Orgs[orgKey(m[1])] {
			return true, false
		}
	}
	for _, part := range reSplitEmployer.Split(field, -1) {
		part = strings.TrimPrefix(strings.TrimSpace(part), "@")
		if part == "" {
			continue
		}
		if in.Orgs[orgKey(part)] {
			return true, false
		}
		if _, partial := names.Similar(part, in.Company); partial {
			return true, false
		}
	}
	strong, weak := map[string]bool{}, map[string]bool{}
	for _, v := range names.CompanyVariants(in.Company, in.Domains) {
		if !v.Slug {
			continue
		}
		k := strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(v.Value))
		if v.Weak {
			weak[k] = true
		} else {
			strong[k] = true
		}
	}
	for _, d := range in.Domains {
		if l, _, ok := strings.Cut(strings.ToLower(d), "."); ok && !weak[l] {
			strong[l] = true
		}
	}
	matched := ""
	for _, w := range names.Words(field) {
		switch {
		case strong[w]:
			matched = "strong"
		case weak[w] && matched == "":
			matched = "weak"
		}
	}
	switch {
	case matched == "":
		return false, !in.Bio
	case matched == "strong" && !in.Bio:
		return true, false
	case in.Corroborated && !reNotEmployee.MatchString(field):
		return true, false
	}
	return false, false // names the company, but not trusted on its own
}

// employerCorroborated reports an independent company tie on an account:
// a company blog link, org membership, commits with a company address, a
// probable identity match, or real contributions to company repos (3 or more,
// or to 2 or more repos), not a single drive-by pull request.
func employerCorroborated(env *engine.Env, e store.Entity, blog string) (bool, error) {
	if blog != "" && env.Run.Config.IsSeedDomain(names.Host(blog)) {
		return true, nil
	}
	evs, err := env.Store.Evidence(e.ID)
	if err != nil {
		return false, err
	}
	for _, ev := range evs {
		switch ev.Feature {
		case "profile_domain_match", "public_member_of_org", "member_of_company_org", "commits_with_company_email", "gpg_uid_company_email":
			if ev.Points > 0 {
				return true, nil
			}
		}
	}
	ms, err := env.Store.Matches(0, e.ID)
	if err != nil {
		return false, err
	}
	byPerson := map[int64][]store.Match{}
	for _, m := range ms {
		byPerson[m.PersonID] = append(byPerson[m.PersonID], m)
	}
	for _, pm := range byPerson {
		if sc, _ := PairScore(pm); sc >= engine.Probable {
			return true, nil
		}
	}
	total, repos := 0.0, 0
	if c, ok := e.Data["contributions"].(map[string]any); ok {
		for _, v := range c {
			if n, _ := v.(float64); n > 0 {
				total += n
				repos++
			}
		}
	}
	return total >= 3 || repos >= 2, nil
}

// dropEvidence deletes a collector's evidence feature from an entity (a fact
// that no longer holds after a rule change).
func dropEvidence(env *engine.Env, id int64, collector, feature string) error {
	evs, err := env.Store.Evidence(id)
	if err != nil {
		return err
	}
	for _, ev := range evs {
		if ev.Collector == collector && ev.Feature == feature {
			if err := env.Store.DeleteEvidence(ev.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// ProfileLink classifies a personal profile URL.
func ProfileLink(raw string) (platform, handle string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", false
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", false
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	parts := strings.FieldsFunc(u.Path, func(r rune) bool { return r == '/' })
	first := ""
	if len(parts) > 0 {
		first, _ = url.PathUnescape(parts[0])
		first = strings.ToLower(strings.TrimPrefix(first, "@"))
	}
	switch {
	case strings.HasSuffix(host, "linkedin.com"):
		if s := linkedinSlug(raw); s != "" {
			return "linkedin", s, true
		}
	case host == "twitter.com" || host == "x.com" || host == "mobile.twitter.com":
		if first != "" && first != "intent" && first != "share" && first != "home" {
			return "x", first, true
		}
	case host == "github.com":
		if first != "" && len(parts) == 1 {
			return "github", first, true
		}
	case host == "gitlab.com":
		if len(parts) == 1 && forgeHandle(first, reservedGitLab) {
			return "gitlab", first, true
		}
	case host == "huggingface.co":
		if len(parts) == 1 && forgeHandle(first, reservedHF) {
			return "huggingface", first, true
		}
	case host == "codeberg.org":
		if len(parts) == 1 && forgeHandle(first, reservedCodeberg) {
			return "codeberg", first, true
		}
	case host == "bitbucket.org":
		if len(parts) == 1 && forgeHandle(first, reservedBitbucket) {
			return "bitbucket", first, true
		}
	case host == "keybase.io":
		if first != "" {
			return "keybase", first, true
		}
	case host == "bsky.app":
		if len(parts) >= 2 && parts[0] == "profile" {
			return "bluesky", strings.ToLower(parts[1]), true
		}
	}
	return "", "", false
}

// personsForAccount returns people already linked (by a "profile" edge) to a social account.
func personsForAccount(env *engine.Env, platform, handle string) ([]int64, int64, error) {
	aid, err := env.Store.Lookup(KAccount, platform, strings.ToLower(handle))
	if err != nil || aid == 0 {
		return nil, aid, err
	}
	ps, err := env.Store.Sources(aid, "profile")
	return ps, aid, err
}

// personEmails returns the known (non-generated) email addresses of a person.
func personEmails(env *engine.Env, pid int64) (real, guessed []string) {
	ids, _ := env.Store.Neighbors(pid, "has_email")
	for _, id := range ids {
		em, err := env.Store.Entity(id)
		if err != nil {
			continue
		}
		if boolean(em.Data, "generated") {
			guessed = append(guessed, em.Key)
		} else {
			real = append(real, em.Key)
		}
	}
	return real, guessed
}

func personName(p store.Entity) people.Name {
	return people.Name{Full: p.Label, First: str(p.Data, "first"), Last: str(p.Data, "last")}
}

// candidate collects match features for one person while a collector works.
type candidates map[int64]map[string]Feature

func (c candidates) add(pid int64, feature, value string, pts float64) {
	if pid == 0 {
		return
	}
	if c[pid] == nil {
		c[pid] = map[string]Feature{}
	}
	if f, ok := c[pid][feature]; !ok || pts > f.Points {
		c[pid][feature] = Feature{feature, value, pts}
	}
}

func (c candidates) write(out *engine.Out, accountID int64, src string) error {
	for pid, fs := range c {
		for _, f := range fs {
			if err := out.Match(pid, accountID, f.Feature, f.Value, f.Points, src); err != nil {
				return err
			}
		}
	}
	return nil
}

// usernameFeatures compares a login with a person's name and work addresses.
func (c candidates) usernameFeatures(env *engine.Env, pid int64, login string) {
	p, err := env.Store.Entity(pid)
	if err != nil {
		return
	}
	n := personName(p)
	l := strings.ToLower(login)
	if len(people.Match(strings.ReplaceAll(l, "-", ""), n)) > 0 || len(people.Match(l, n)) > 0 {
		c.add(pid, "username_matches_name", login, MUsernameName)
	}
	real, _ := personEmails(env, pid)
	for _, em := range real {
		if local, _, _ := strings.Cut(em, "@"); strings.EqualFold(local, l) {
			c.add(pid, "username_is_email_local", em, MUsernameLocal)
		}
	}
}

func isRole(e store.Entity) bool { return boolean(e.Data, "role_address") }

// GitHubWeb is the base for non-API GitHub URLs (tests point it at a fake).
var GitHubWeb = "https://github.com/"

// GHUserProfile reads the GitHub profile, social links and GPG keys of every
// affiliated or candidate account. It scores the account's affiliation, ties it
// to people (work email, link-back, name), and creates a person for an
// affiliated account that shows a real name.
type GHUserProfile struct{}

func (GHUserProfile) Name() string { return "gh_user_profile" }

func (GHUserProfile) Accepts(env *engine.Env, e store.Entity) bool {
	if e.Kind != KAccount || e.Platform != "github" {
		return false
	}
	if e.Points >= engine.Possible {
		return true
	}
	ok, _ := env.Store.HasMatch(e.ID)
	return ok
}

type ghSocial struct {
	Provider string `json:"provider"`
	URL      string `json:"url"`
}

func (GHUserProfile) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	var p struct {
		ghProfile
		Twitter string `json:"twitter_username"`
	}
	r, err := env.GitHub.GetJSON(ctx, "/users/"+url.PathEscape(e.Key), &p)
	if errors.Is(err, github.ErrNotFound) {
		_, err := out.Entity(KAccount, "github", e.Key, "", map[string]any{"exists": false})
		return err
	}
	if err != nil {
		return err
	}
	src := r.URL
	data := map[string]any{
		"exists": true, "gh_type": p.Type, "name": p.Name, "company": p.Company, "blog": p.Blog, "email": p.Email,
		"location": p.Location, "bio": p.Bio, "twitter": p.Twitter, "public_repos": p.PublicRepos,
		"followers": p.Followers, "created_at": p.CreatedAt, "url": p.HTMLURL, "gh_id": p.ID,
	}
	if p.Type != "User" {
		_, err := out.Entity(KAccount, "github", e.Key, p.Login, data)
		return err
	}
	var socials []ghSocial
	if _, err := env.GitHub.GetJSON(ctx, "/users/"+url.PathEscape(e.Key)+"/social_accounts", &socials); err != nil && !errors.Is(err, github.ErrNotFound) {
		out.Gap("account:github:"+e.Key, "social accounts: "+err.Error())
	}
	var socialURLs []string
	for _, s := range socials {
		socialURLs = append(socialURLs, s.URL)
	}
	data["social"] = socialURLs
	uids := fetchGPGUIDs(ctx, env, out, e.Key)
	if len(uids) > 0 {
		data["gpg_uids"] = uids
	}
	if _, err := out.Entity(KAccount, "github", e.Key, p.Login, data); err != nil {
		return err
	}

	// Affiliation of the account itself.
	cfg := env.Run.Config
	gained := 0.0
	ev := func(feature, value string, pts float64) error {
		if pts > 0 {
			gained += pts
		}
		return out.Evidence(e.ID, feature, value, pts, src)
	}
	corroborated, err := employerCorroborated(env, e, p.Blog)
	if err != nil {
		return err
	}
	orgs := companyOrgs(env, "github")
	in := EmployerInput{Company: cfg.Company, Domains: cfg.SeedDomains(), Orgs: orgs, Field: p.Company, Corroborated: corroborated}
	ours, other := EmployerOf(in)
	switch {
	case ours:
		err = ev("profile_company_names_company", p.Company, PtsProfileCompany)
	case other:
		err = ev("profile_company_other", p.Company, PtsProfileOtherCompany)
	default:
		err = dropEvidence(env, e.ID, "gh_user_profile", "profile_company_other")
	}
	if err != nil {
		return err
	}
	if !ours && p.Bio != "" {
		in.Field, in.Bio = p.Bio, true
		if b, _ := EmployerOf(in); b {
			if err := ev("bio_mentions_company", p.Bio, PtsBioMentions); err != nil {
				return err
			}
		}
	}
	if p.Blog != "" && cfg.IsSeedDomain(names.Host(p.Blog)) {
		if err := ev("profile_domain_match", "blog="+p.Blog, PtsDomainMatch); err != nil {
			return err
		}
	}
	type workEmail struct {
		addr, feature string
		acct, match   float64
	}
	var work []workEmail
	if p.Email != "" && cfg.IsSeedDomain(names.Host(p.Email)) {
		work = append(work, workEmail{strings.ToLower(p.Email), "public_email_on_company_domain", PtsPublicCompanyEmail, MWorkEmail})
	}
	for _, uid := range uids {
		if m := reUIDEmail.FindStringSubmatch(uid); m != nil && cfg.IsSeedDomain(names.Host(m[1])) {
			work = append(work, workEmail{strings.ToLower(m[1]), "gpg_uid_company_email", PtsGPGCompanyEmail, MGPGEmail})
		}
	}
	for _, w := range work {
		if err := ev(w.feature, w.addr, w.acct); err != nil {
			return err
		}
	}
	if acctEv, err := env.Store.Evidence(e.ID); err == nil {
		for _, x := range acctEv {
			if x.Feature == "commits_with_company_email" {
				work = append(work, workEmail{x.Value, "commit_email_on_company_domain", 0, MWorkEmail})
			}
		}
	}

	// Who is this?
	c := candidates{}
	n, nameOK := people.ParseName(p.Name)
	madeHere := map[int64]bool{} // people created from this profile: their name match would be circular
	for _, w := range work {
		// A GPG UID is self-asserted: it may tie the account to an existing
		// person, but never creates one.
		create := nameOK && w.feature != "gpg_uid_company_email"
		pid, created, err := ownerOrCreate(env, out, w.addr, n, create, p.Location)
		if err != nil {
			return err
		}
		if created {
			madeHere[pid] = true
		}
		if pid != 0 && w.feature != "gpg_uid_company_email" { // a GPG claim stays a match, never employment evidence
			pp := float64(PtsCommitCompanyEmail)
			if w.feature == "public_email_on_company_domain" {
				pp = PtsPublicCompanyEmail
			}
			if err := out.Evidence(pid, w.feature, w.addr, pp, src); err != nil {
				return err
			}
		}
		if _, err := linkEmail(out, pid, w.addr, nil); err != nil {
			return err
		}
		feature := map[string]string{
			"public_email_on_company_domain": "public_email_is_work_email",
			"gpg_uid_company_email":          "gpg_uid_is_work_email",
			"commit_email_on_company_domain": "commit_email_is_work_email",
		}[w.feature]
		c.add(pid, feature, w.addr, w.match)
	}
	links := socialURLs
	if p.Twitter != "" {
		links = append(links, "https://x.com/"+p.Twitter)
	}
	if p.Blog != "" {
		links = append(links, p.Blog)
	}
	for _, l := range links {
		plat, handle, ok := ProfileLink(l)
		if !ok || plat == "github" {
			continue
		}
		ps, _, err := personsForAccount(env, plat, handle)
		if err != nil {
			return err
		}
		sid, err := linkAccount(out, 0, plat, handle, "")
		if err != nil {
			return err
		}
		if err := out.Edge(e.ID, sid, "social"); err != nil {
			return err
		}
		for _, pid := range ps {
			c.add(pid, "links_to_person_profile", plat+":"+handle, MLinkBack)
		}
	}
	if nameOK {
		if pid, err := env.Store.Lookup(KPerson, "", n.Key()); err != nil {
			return err
		} else if pid != 0 && !madeHere[pid] {
			c.add(pid, "name_exact", p.Name, MNameRare)
		}
	}
	prior, err := env.Store.Matches(0, e.ID)
	if err != nil {
		return err
	}
	for _, m := range prior {
		if _, ok := c[m.PersonID]; !ok {
			c[m.PersonID] = map[string]Feature{}
		}
	}
	// An affiliated account with a real name and no person yet becomes a person.
	if len(c) == 0 && nameOK && e.Points+gained >= engine.Probable {
		pid, err := upsertPerson(out, n, "", p.Location)
		if err != nil {
			return err
		}
		c.add(pid, "person_from_account_profile", e.Key, MFromProfile)
	}
	for pid := range c {
		c.usernameFeatures(env, pid, e.Key)
		if ours {
			c.add(pid, "profile_names_employer", p.Company, MEmployer)
		}
	}
	return c.write(out, e.ID, src)
}

var reUIDEmail = regexp.MustCompile(`<([^<>\s]+@[^<>\s]+)>`)

func fetchGPGUIDs(ctx context.Context, env *engine.Env, out *engine.Out, login string) []string {
	r, err := env.HTTP.Get(ctx, GitHubWeb+url.PathEscape(login)+".gpg", nil)
	if err != nil {
		out.Gap("account:github:"+login, "gpg keys: "+err.Error())
		return nil
	}
	if r.Status != 200 {
		return nil
	}
	return GPGUserIDs(r.Body)
}

// GPGUserIDs extracts the User ID strings from one or more ASCII-armored public keys.
func GPGUserIDs(armored []byte) []string {
	var uids []string
	seen := map[string]bool{}
	lines := strings.Split(strings.ReplaceAll(string(armored), "\r", ""), "\n")
	for i := 0; i < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "-----BEGIN PGP PUBLIC KEY BLOCK") {
			continue
		}
		i++
		for i < len(lines) && strings.Contains(lines[i], ":") { // armor headers
			i++
		}
		var body strings.Builder
		for ; i < len(lines); i++ {
			l := strings.TrimSpace(lines[i])
			if strings.HasPrefix(l, "-----END") || (strings.HasPrefix(l, "=") && len(l) == 5) {
				break
			}
			body.WriteString(l)
		}
		raw, err := base64.StdEncoding.DecodeString(body.String())
		if err != nil {
			continue
		}
		for _, u := range pgpUIDs(raw) {
			if !seen[u] {
				seen[u] = true
				uids = append(uids, u)
			}
		}
	}
	return uids
}

// pgpUIDs walks OpenPGP packets (RFC 4880 section 4.2) and returns User ID packets.
func pgpUIDs(b []byte) []string {
	var out []string
	for len(b) > 1 {
		h := b[0]
		if h&0x80 == 0 {
			break
		}
		var tag, n, hl int
		if h&0x40 != 0 {
			tag = int(h & 0x3f)
			l0 := int(b[1])
			switch {
			case l0 < 192:
				n, hl = l0, 2
			case l0 < 224 && len(b) >= 3:
				n, hl = (l0-192)<<8+int(b[2])+192, 3
			case l0 == 255 && len(b) >= 6:
				n, hl = int(binary.BigEndian.Uint32(b[2:6])), 6
			default:
				return out // partial lengths do not occur in key material
			}
		} else {
			tag = int(h>>2) & 0x0f
			switch h & 3 {
			case 0:
				n, hl = int(b[1]), 2
			case 1:
				if len(b) < 3 {
					return out
				}
				n, hl = int(binary.BigEndian.Uint16(b[1:3])), 3
			case 2:
				if len(b) < 5 {
					return out
				}
				n, hl = int(binary.BigEndian.Uint32(b[1:5])), 5
			default:
				n, hl = len(b)-1, 1
			}
		}
		if n < 0 || hl+n > len(b) {
			break
		}
		if tag == 13 {
			out = append(out, string(b[hl:hl+n]))
		}
		b = b[hl+n:]
	}
	return out
}

// companyAddress is a known or guessed address on a seed domain worth looking up.
func companyAddress(env *engine.Env, e store.Entity) bool {
	if e.Kind != KEmail || isRole(e) || !env.Run.Config.IsSeedDomain(names.Host(e.Key)) {
		return false
	}
	if e.Points >= engine.Possible {
		return true
	}
	if boolean(e.Data, "generated") {
		ps, _ := env.Store.Sources(e.ID, "has_email")
		return len(ps) > 0
	}
	return false
}

// GHCommitEmail runs an exact author-email commit search for every company
// address (known or guessed). The accounts that authored those commits are
// the address owners, and the repos are where employees push code.
type GHCommitEmail struct{}

func (GHCommitEmail) Name() string { return "gh_commit_email" }

func (GHCommitEmail) Accepts(env *engine.Env, e store.Entity) bool { return companyAddress(env, e) }

// commitSearchBudget caps the requests the commit search may spend per address
// (100 commits per request; search allows 30 requests a minute).
func commitSearchBudget() int { return envInt("MUNCHER_COMMIT_SEARCH_REQUESTS", 50) }

type commitHit struct {
	SHA     string `json:"sha"`
	HTMLURL string `json:"html_url"`
	Author  *struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"author"`
	Commit struct {
		Author struct {
			Name  string `json:"name"`
			Email string `json:"email"`
			Date  string `json:"date"`
		} `json:"author"`
	} `json:"commit"`
	Repository struct {
		FullName string `json:"full_name"`
		Fork     bool   `json:"fork"`
		Private  bool   `json:"private"`
	} `json:"repository"`
}

// commitSearchEnd bounds the date slices: far in the future, so commits with
// bogus clock dates are covered (the empty upper slices cost a request each).
var commitSearchEnd = time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)

// maxWorkSHAs caps the commits recorded per repo and address (work_shas).
const maxWorkSHAs = 200

// addWorkCommits records a commit-search repo and its company-address commits.
// It holds scopeMu, as CodeMirror does when it decides that a repo is a copy:
// a repo already skipped as a copy is re-queued, since the new commits may be
// in no mirrored repo.
func addWorkCommits(env *engine.Env, out *engine.Out, full string, data map[string]any) (int64, error) {
	scopeMu.Lock()
	defer scopeMu.Unlock()
	rid, err := out.Entity(KRepo, "github", strings.ToLower(full), full, data)
	if err != nil {
		return 0, err
	}
	cur, err := env.Store.Entity(rid)
	if err != nil {
		return 0, err
	}
	if str(cur.Data, "copy_of") != "" && str(cur.Data, "mirror") == "skipped" {
		if err := env.Store.ResetJobs(rid, mirrorJobsFor(cur)...); err != nil {
			return 0, err
		}
	}
	return rid, nil
}

func (GHCommitEmail) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	var res struct {
		Total int
		Items []commitHit
	}
	src := ""
	seen := map[string]bool{}
	// More than 1000 commits: slice by author date until every slice fits.
	sr, err := slicedSearch{
		Path: "/search/commits", Query: "author-email:" + e.Key, Slice: dateSlice,
		Lo: 0, Hi: daysUntil(commitSearchEnd), Budget: commitSearchBudget(),
		Page: func(p github.Page) error {
			if src == "" {
				src = p.URL
			}
			for _, raw := range p.Items {
				var h commitHit
				if err := json.Unmarshal(raw, &h); err != nil {
					return err
				}
				k := strings.ToLower(h.Repository.FullName) + "@" + h.SHA
				if h.SHA != "" && seen[k] {
					continue
				}
				seen[k] = true
				res.Items = append(res.Items, h)
			}
			return nil
		},
	}.Run(ctx, env.GitHub)
	if err != nil {
		return err
	}
	res.Total = sr.Total
	if res.Total == 0 {
		return nil
	}
	subject := "email:" + e.Key
	if sr.OutOfFunds {
		out.Gap(subject, fmt.Sprintf("commit search stopped at the budget of %d requests (MUNCHER_COMMIT_SEARCH_REQUESTS)", commitSearchBudget()))
	}
	if len(res.Items) < res.Total {
		out.Gap(subject, fmt.Sprintf("commit search: read %d of about %d commits", len(res.Items), res.Total))
	}
	// allowAuthor takes only a well-formed address. A key recorded before
	// NormAddr existed (an older run's git author with a space or bracket in
	// it) cannot be an allowed author, so its repos are left out with a gap
	// instead of failing the whole job on every retry.
	_, addrOK := people.NormAddr(e.Key)
	if !addrOK {
		out.Gap(subject, "commit search repos not recorded: the address is not one valid address, so no repo can be scoped to it")
	}
	generated := boolean(e.Data, "generated")
	pids, err := env.Store.Sources(e.ID, "has_email")
	if err != nil {
		return err
	}
	if err := out.Evidence(e.ID, "seen_in_public_commits", fmt.Sprint(res.Total), PtsAddressSeen, src); err != nil {
		return err
	}
	if len(pids) == 0 && !generated {
		// A company address with commits but no person yet (git name was a handle):
		// name the person from the most used commit author name that parses.
		counts := map[string]int{}
		for _, it := range res.Items {
			counts[it.Commit.Author.Name]++
		}
		for len(counts) > 0 {
			nm := bestName(counts)
			delete(counts, nm)
			n, ok := people.ParseName(nm)
			if !ok {
				continue
			}
			pid, _, err := ownerOrCreate(env, out, e.Key, n, true, "")
			if err != nil {
				return err
			}
			if err := out.Evidence(pid, "commit_email_on_company_domain", e.Key, PtsCommitCompanyEmail, src); err != nil {
				return err
			}
			pids = []int64{pid}
			break
		}
	}
	type acct struct {
		names map[string]bool
		repos map[string]bool
	}
	accts := map[string]*acct{}
	// Commits per repo: work_shas lets CodeMirror skip copies of a repo that
	// is already mirrored (re-uploads hold the same commits).
	shas := map[string][]string{}
	seenSHA := map[string]bool{}
	capped := map[string]bool{}
	for _, it := range res.Items {
		k := strings.ToLower(it.Repository.FullName)
		if k == "" || it.SHA == "" {
			continue
		}
		if !seenSHA[k+"@"+it.SHA] {
			seenSHA[k+"@"+it.SHA] = true
			if len(shas[k]) < maxWorkSHAs {
				shas[k] = append(shas[k], it.SHA)
			} else {
				capped[k] = true // incomplete: CodeMirror never skips it as a copy
			}
		}
		// A search that could not read every commit (budget, a day over the
		// result cap, GitHub timing out) leaves every repo's list possibly
		// incomplete.
		capped[k] = capped[k] || sr.Truncated || sr.Incomplete
	}
	repoDone := map[string]bool{}
	for _, it := range res.Items {
		full := it.Repository.FullName
		if full != "" && addrOK && !repoDone[strings.ToLower(full)] {
			repoDone[strings.ToLower(full)] = true
			data := map[string]any{"fork": it.Repository.Fork}
			if it.Repository.Private {
				data["private"] = true
			}
			if capped[strings.ToLower(full)] {
				data["work_shas_capped"] = true
			}
			rid, err := addWorkCommits(env, out, full, data)
			if err != nil {
				return err
			}
			// The evidence and commits go through allowAuthor, which also
			// re-queues an author-filtered scan that ran without this address.
			if err := allowAuthor(env, out, rid, e.Key, shas[strings.ToLower(full)], "employee_commit_with_company_email", it.HTMLURL); err != nil {
				return err
			}
			if err := setScope(env, out, rid, ScopeWorkEmail); err != nil {
				return err
			}
		}
		if it.Author == nil || it.Author.Login == "" || it.Author.Type == "Bot" {
			continue
		}
		login := orgKey(it.Author.Login)
		a := accts[login]
		if a == nil {
			a = &acct{names: map[string]bool{}, repos: map[string]bool{}}
			accts[login] = a
		}
		a.names[it.Commit.Author.Name] = true
		if full != "" {
			a.repos[strings.ToLower(full)] = true
		}
	}
	for login, a := range accts {
		aid, err := out.Entity(KAccount, "github", login, login, nil)
		if err != nil {
			return err
		}
		if err := out.Evidence(aid, "commits_with_company_email", e.Key, PtsCommitsCompanyEmail, src); err != nil {
			return err
		}
		for full := range a.repos {
			if rid, _ := env.Store.Lookup(KRepo, "github", full); rid != 0 {
				if err := out.Edge(aid, rid, "contributed"); err != nil {
					return err
				}
			}
		}
		for _, pid := range pids {
			pts, feature := float64(MWorkEmail), "commit_email_is_work_email"
			if generated {
				pts, feature = MGuessedEmail, "commit_email_is_guessed_address"
				if p, err := env.Store.Entity(pid); err == nil {
					for nm := range a.names {
						if n, ok := people.ParseName(nm); ok && n.Key() == p.Key {
							pts, feature = MWorkEmail, "commit_email_is_work_email"
						}
					}
				}
			}
			if err := out.Match(pid, aid, feature, e.Key, pts, src); err != nil {
				return err
			}
			if generated && pts == MWorkEmail {
				// The guess is real: the person committed with it under their own name.
				if err := out.Evidence(pid, "commit_email_on_company_domain", e.Key, PtsCommitCompanyEmail, src); err != nil {
					return err
				}
				if _, err := out.Entity(KEmail, "", e.Key, "", map[string]any{"generated": false, "confirmed_by": "commit_search"}); err != nil {
					return err
				}
				if err := out.Evidence(e.ID, "commit_email_on_company_domain", "commit search", PtsCommitCompanyEmail, src); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// GravatarBase is the Gravatar REST API base (tests point it at a fake).
var GravatarBase = "https://api.gravatar.com/v3"

// Gravatar looks up the profile of each company address by SHA-256 hash. A
// profile proves the address exists, and its verified accounts are tied to the
// address owner.
type Gravatar struct{}

func (Gravatar) Name() string { return "gravatar" }

func (Gravatar) Accepts(env *engine.Env, e store.Entity) bool { return companyAddress(env, e) }

func (Gravatar) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(e.Key))))
	u := GravatarBase + "/profiles/" + hex.EncodeToString(sum[:])
	h := map[string]string{"Accept": "application/json"}
	if k := keys.Get("GRAVATAR_API_KEY"); k != "" {
		h["Authorization"] = "Bearer " + k
	}
	r, err := env.HTTP.Get(ctx, u, h)
	if err != nil {
		return err
	}
	switch {
	case r.Status == 404:
		return nil
	case r.Status != 200:
		return fmt.Errorf("gravatar HTTP %d", r.Status)
	}
	var g struct {
		DisplayName string `json:"display_name"`
		ProfileURL  string `json:"profile_url"`
		Location    string `json:"location"`
		JobTitle    string `json:"job_title"`
		Company     string `json:"company"`
		Verified    []struct {
			ServiceType string `json:"service_type"`
			URL         string `json:"url"`
			Hidden      bool   `json:"is_hidden"`
		} `json:"verified_accounts"`
	}
	if err := json.Unmarshal(r.Body, &g); err != nil {
		return err
	}
	src := firstNonEmpty(g.ProfileURL, u)
	if _, err := out.Entity(KEmail, "", e.Key, "", map[string]any{"gravatar": g.ProfileURL}); err != nil {
		return err
	}
	if err := out.Evidence(e.ID, "gravatar_profile_exists", g.ProfileURL, PtsAddressSeen, src); err != nil {
		return err
	}
	pids, err := env.Store.Sources(e.ID, "has_email")
	if err != nil {
		return err
	}
	generated := boolean(e.Data, "generated")
	for _, v := range g.Verified {
		plat, handle, ok := ProfileLink(v.URL)
		if !ok || v.Hidden {
			continue
		}
		if plat != "github" && plat != "gitlab" && plat != "huggingface" {
			for _, pid := range pids {
				if _, err := linkAccount(out, pid, plat, handle, "profile"); err != nil {
					return err
				}
			}
			continue
		}
		aid, err := linkAccount(out, 0, plat, handle, "")
		if err != nil {
			return err
		}
		for _, pid := range pids {
			pts := float64(MGravatar)
			if generated {
				pts = MGuessedEmail
			}
			if err := out.Match(pid, aid, "gravatar_verifies_account", e.Key, pts, src); err != nil {
				return err
			}
			if p, err := env.Store.Entity(pid); err == nil && g.DisplayName != "" {
				if n, ok := people.ParseName(g.DisplayName); ok && n.Key() == p.Key {
					if err := out.Match(pid, aid, "name_exact", g.DisplayName, MNameRare, src); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// identityPassMeta is set once the cheap identity collectors reached a fixed
// point; name searches only run after that so they skip people already resolved.
const identityPassMeta = "identity_pass"

func hasConfirmedAccount(env *engine.Env, pid int64, platform string) bool {
	ids, _ := env.Store.Neighbors(pid, "same_as")
	for _, id := range ids {
		if a, err := env.Store.Entity(id); err == nil && a.Platform == platform {
			return true
		}
	}
	return false
}

// GHNameSearch searches GitHub users by full name for affiliated people that no
// stronger signal resolved. Hits only carry name evidence (capped), so they
// need corroboration from the profile collector to become matches.
type GHNameSearch struct{}

func (GHNameSearch) Name() string { return "gh_name_search" }

func (GHNameSearch) Accepts(env *engine.Env, e store.Entity) bool {
	if e.Kind != KPerson || e.Points < engine.Probable {
		return false
	}
	if v, _ := env.Store.Meta(identityPassMeta); v == "" {
		return false
	}
	return !hasConfirmedAccount(env, e.ID, "github")
}

// maxNameHits caps candidates per name; more than that means the name is common.
const maxNameHits = 10

func (GHNameSearch) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	full := strings.TrimSpace(reParen.ReplaceAllString(e.Label, " "))
	if full == "" {
		return nil
	}
	var res struct {
		Total int `json:"total_count"`
		Items []struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		} `json:"items"`
	}
	r, err := env.GitHub.GetJSON(ctx, "/search/users?per_page="+fmt.Sprint(maxNameHits)+"&q="+github.Q(`fullname:"`+full+`" type:user`), &res)
	if err != nil {
		return err
	}
	pts := float64(MNameRare)
	if res.Total > 3 {
		pts = MNameCommon
	}
	if res.Total > maxNameHits {
		out.Gap("person:"+e.Key, fmt.Sprintf("name search: %d GitHub users named %q, checked the top %d", res.Total, full, maxNameHits))
	}
	for _, it := range res.Items {
		aid, err := out.Entity(KAccount, "github", orgKey(it.Login), it.Login, nil)
		if err != nil {
			return err
		}
		if err := out.Match(e.ID, aid, "name_exact", full, pts, r.URL); err != nil {
			return err
		}
	}
	return nil
}

var reParen = regexp.MustCompile(`\([^)]*\)|\[[^]]*\]`)

// ForgeBases are the other forges' roots (tests override them). Bitbucket
// serves its API on another host than its web pages and clones.
var ForgeBases = struct{ GitLab, HuggingFace, Codeberg, Bitbucket, BitbucketAPI string }{
	"https://gitlab.com", "https://huggingface.co", "https://codeberg.org", "https://bitbucket.org", "https://api.bitbucket.org",
}

// OtherForges checks whether a person's confirmed GitHub login also exists on
// GitLab, Hugging Face and Codeberg, and scores the profile found there.
// Bitbucket cannot be searched by username (only by account UUID), so it is
// not checked. A forge the operator disabled is not asked.
type OtherForges struct{}

func (OtherForges) Name() string { return "forge_usernames" }

func (OtherForges) Accepts(env *engine.Env, e store.Entity) bool {
	if e.Kind != KAccount || e.Platform != "github" {
		return false
	}
	ps, _ := env.Store.Sources(e.ID, "same_as")
	return len(ps) > 0
}

type forgeProfile struct {
	platform, handle, name, url string
	links                       []string
	email, employer             string
	orgs                        []string
	github                      string // the GitHub handle the profile links to
}

// forgeLookup finds a login on one forge. It returns nil without an error
// when the forge has no such user. gap reports a partial lookup.
type forgeLookup func(ctx context.Context, env *engine.Env, login string, gap func(string)) (*forgeProfile, error)

var forgeLookups = []struct {
	source string
	find   forgeLookup
}{
	{SrcGitLab, gitlabUser},
	{SrcHuggingFace, hfUser},
	{SrcCodeberg, codebergUser},
}

func (OtherForges) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	pids, err := env.Store.Sources(e.ID, "same_as")
	if err != nil {
		return err
	}
	subject := "account:github:" + e.Key
	var found []forgeProfile
	// A spent budget ends only that forge's lookup. The error is returned
	// after the others are recorded, so the engine skips the job and a later
	// run (with a raised budget) repeats it.
	var stop error
	for _, l := range forgeLookups {
		if !env.Run.Config.SourceEnabled(l.source) {
			continue
		}
		fp, err := l.find(ctx, env, e.Key, func(r string) { out.Gap(subject, l.source+" lookup: "+r) })
		switch {
		case stopErr(ctx, err):
			stop = errors.Join(stop, err)
		case err != nil:
			out.Gap(subject, l.source+" lookup: "+err.Error())
		case fp != nil:
			found = append(found, *fp)
		}
	}
	for _, fp := range found {
		if err := scoreForgeProfile(env, out, e, pids, fp); err != nil {
			return err
		}
	}
	return stop
}

// scoreForgeProfile records one forge account and its matches with the
// people behind the confirmed GitHub login.
func scoreForgeProfile(env *engine.Env, out *engine.Out, e store.Entity, pids []int64, fp forgeProfile) error {
	cfg := env.Run.Config
	data := map[string]any{"name": fp.name, "url": fp.url, "employer": fp.employer, "links": fp.links, "orgs": fp.orgs, "exists": true}
	if fp.github != "" {
		data["github"] = fp.github
	}
	aid, err := out.Entity(KAccount, fp.platform, fp.handle, fp.handle, data)
	if err != nil {
		return err
	}
	orgs := companyOrgs(env, fp.platform)
	ours, _ := Employer(cfg.Company, orgs, fp.employer)
	if ours {
		if err := out.Evidence(aid, "profile_company_names_company", fp.employer, PtsProfileCompany, fp.url); err != nil {
			return err
		}
	}
	for _, o := range fp.orgs {
		if orgs[orgKey(o)] {
			if err := out.Evidence(aid, "member_of_company_org", o, PtsOrgMember, fp.url); err != nil {
				return err
			}
		}
	}
	emailOK := fp.email != "" && cfg.IsSeedDomain(names.Host(fp.email))
	if emailOK {
		if err := out.Evidence(aid, "public_email_on_company_domain", fp.email, PtsPublicCompanyEmail, fp.url); err != nil {
			return err
		}
	}
	c := candidates{}
	for _, pid := range pids {
		c.add(pid, "same_username_other_platform", "github:"+e.Key, MSameUsername)
		p, err := env.Store.Entity(pid)
		if err != nil {
			continue
		}
		if n, ok := people.ParseName(fp.name); ok && n.Key() == p.Key {
			c.add(pid, "name_exact", fp.name, MNameRare)
		}
		if ours {
			c.add(pid, "profile_names_employer", fp.employer, MEmployer)
		}
		if emailOK {
			if owner, _ := personForEmail(env, fp.email); owner == pid {
				c.add(pid, "public_email_is_work_email", fp.email, MWorkEmail)
			}
		}
	}
	for _, l := range fp.links {
		plat, handle, ok := ProfileLink(l)
		if !ok {
			continue
		}
		if plat == "github" && handle == e.Key {
			// The forge profile names the confirmed GitHub account itself.
			for _, pid := range pids {
				c.add(pid, "links_to_confirmed_account", "github:"+handle, MLinkBack)
			}
			if err := out.Edge(aid, e.ID, "links_to"); err != nil {
				return err
			}
			continue
		}
		ps, _, err := personsForAccount(env, plat, handle)
		if err != nil {
			return err
		}
		for _, pid := range ps {
			c.add(pid, "links_to_person_profile", plat+":"+handle, MLinkBack)
		}
	}
	return c.write(out, aid, fp.url)
}

// socialLinks turns profile handles into the URLs ProfileLink understands.
func socialLinks(handles map[string]string) []string {
	var out []string
	add := func(prefix, h string) {
		if h = strings.TrimPrefix(strings.TrimSpace(h), "@"); h != "" && !strings.ContainsAny(h, "/?#") {
			out = append(out, prefix+h)
		}
	}
	add("https://github.com/", handles["github"])
	if l := strings.TrimSpace(handles["linkedin"]); strings.Contains(l, "linkedin.com") {
		out = append(out, l)
	} else {
		add("https://www.linkedin.com/in/", l)
	}
	add("https://x.com/", firstNonEmpty(handles["twitter"], handles["x"]))
	add("https://bsky.app/profile/", handles["bluesky"])
	return out
}

// gitlabUser looks a login up on GitLab. The token goes out as
// "Authorization: Bearer" only (REVIEW G3.3). The full profile, with the
// github field that links back to a GitHub account, needs a token.
func gitlabUser(ctx context.Context, env *engine.Env, login string, gap func(string)) (*forgeProfile, error) {
	c, err := gitlabClient(env)
	if err != nil {
		return nil, err
	}
	u, err := c.UserByUsername(ctx, login)
	if errors.Is(err, forge.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	fp := &forgeProfile{platform: "gitlab", handle: strings.ToLower(u.Username), name: u.Name, email: u.PublicEmail}
	if w, ok := forgeURL(u.WebURL, ForgeBases.GitLab, "/"+u.Username); ok {
		fp.url = w
	}
	if !c.Authenticated() {
		return fp, nil
	}
	d, err := c.User(ctx, u.ID)
	if stopErr(ctx, err) {
		return fp, err
	}
	if err != nil {
		gap("full profile: " + err.Error())
		return fp, nil
	}
	fp.name = firstNonEmpty(d.Name, fp.name)
	fp.email = firstNonEmpty(d.PublicEmail, fp.email)
	fp.employer, fp.github = d.Organization, strings.TrimPrefix(strings.TrimSpace(d.GitHub), "@")
	fp.links = socialLinks(map[string]string{"github": fp.github, "linkedin": d.LinkedIn, "twitter": d.Twitter})
	if d.WebsiteURL != "" {
		fp.links = append(fp.links, d.WebsiteURL)
	}
	return fp, nil
}

// hfUser looks a login up on Hugging Face: the overview, then the socials,
// whose github handle is a direct link-back.
func hfUser(ctx context.Context, env *engine.Env, login string, gap func(string)) (*forgeProfile, error) {
	c, err := hfClient(env)
	if err != nil {
		return nil, err
	}
	h, err := c.UserOverview(ctx, login)
	if errors.Is(err, forge.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if h.Type != "" && h.Type != "user" {
		return nil, nil
	}
	fp := &forgeProfile{platform: "huggingface", handle: strings.ToLower(firstNonEmpty(h.User, login)), name: h.Fullname,
		url: ForgeBases.HuggingFace + "/" + url.PathEscape(firstNonEmpty(h.User, login))}
	for _, o := range h.Orgs {
		fp.orgs = append(fp.orgs, o.Name)
	}
	s, err := c.UserSocials(ctx, firstNonEmpty(h.User, login))
	switch {
	case stopErr(ctx, err):
		return fp, err
	case errors.Is(err, forge.ErrNotFound):
	case err != nil:
		gap("socials: " + err.Error())
	default:
		fp.github = strings.TrimPrefix(strings.TrimSpace(s.Handles["github"]), "@")
		fp.links = socialLinks(s.Handles)
	}
	return fp, nil
}

// codebergUser looks a login up on Codeberg. /users/{name} also answers for
// orgs, so a name that is an org is not a person's account. The
// <login>@noreply.codeberg.org placeholder is never an email.
func codebergUser(ctx context.Context, env *engine.Env, login string, _ func(string)) (*forgeProfile, error) {
	c, err := codebergClient(env)
	if err != nil {
		return nil, err
	}
	u, err := c.User(ctx, login)
	if errors.Is(err, forge.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := c.Org(ctx, u.Name()); err == nil {
		return nil, nil
	} else if !errors.Is(err, forge.ErrNotFound) {
		return nil, err
	}
	fp := &forgeProfile{platform: "codeberg", handle: strings.ToLower(u.Name()), name: u.FullName}
	if w, ok := forgeURL(u.HTMLURL, ForgeBases.Codeberg, "/"+u.Name()); ok {
		fp.url = w
	}
	if em, ok := people.NormAddr(u.Email); ok && !strings.HasPrefix(names.Host(em), "noreply.") {
		fp.email = em
	}
	if u.Website != "" {
		fp.links = append(fp.links, u.Website)
	}
	return fp, nil
}
