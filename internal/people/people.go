// Package people parses person names, classifies job titles, and infers a
// company's email address format from known (name, email) pairs.
package people

import (
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/panterasbook29/secretMuncher/internal/names"
)

var honorifics = map[string]bool{
	"mr": true, "mrs": true, "ms": true, "miss": true, "dr": true, "prof": true, "sir": true,
	"jr": true, "sr": true, "ii": true, "iii": true, "iv": true, "phd": true, "md": true, "mba": true,
	"cissp": true, "oscp": true, "pmp": true, "cpa": true, "msc": true, "bsc": true, "ceh": true,
}

// Words that start handles and team names, never a person's first name.
var notFirstNames = map[string]bool{"the": true, "team": true, "admin": true, "root": true, "user": true, "my": true, "mr": true, "official": true}

// Name is a parsed person name.
type Name struct {
	Full  string `json:"full"`
	First string `json:"first"`
	Last  string `json:"last"`
}

// Key is the dedupe key for a person ("jane doe").
func (n Name) Key() string { return n.First + " " + n.Last }

// reNameTail finds a title or employer appended to a name. A hyphen inside a
// word ("Doe-Smith") is kept; a spaced dash or " at " starts the tail.
var reNameTail = regexp.MustCompile(`\s+(?:[-–—]|@|at)\s+`)

var reParen = regexp.MustCompile(`\([^)]*\)|\[[^]]*\]`)

// placeholderNames are git user.name values copied from setup guides: they
// name no one, and parsing them would merge different people into one.
var placeholderNames = map[string]bool{"your name": true, "full name": true, "first last": true, "firstname lastname": true,
	"first name": true, "last name": true, "name surname": true, "user name": true, "your full name": true}

// IsPlaceholderName reports a setup-guide git name such as "Your Name" or
// "Your Real Name".
func IsPlaceholderName(full string) bool {
	ws := strings.Fields(strings.ToLower(names.Fold(full)))
	for i := range ws {
		ws[i] = strings.Trim(ws[i], ".'\"")
	}
	return len(ws) > 0 && (placeholderNames[strings.Join(ws, " ")] || placeholderFirst[ws[0]] ||
		(len(ws) > 1 && placeholderNames[ws[0]+" "+ws[len(ws)-1]]))
}

// placeholderFirst are first words no real name starts with ("Your Real
// Name", "Your Name Here", "Firstname Lastname").
var placeholderFirst = map[string]bool{"your": true, "yourname": true, "firstname": true}

// ParseName extracts first and last name. It rejects handles and single words
// ("jdoe", "build-bot") because those cannot be turned into email candidates,
// and setup-guide placeholders ("Your Name").
func ParseName(full string) (Name, bool) {
	full = strings.TrimSpace(reParen.ReplaceAllString(full, " "))
	full = strings.NewReplacer("’", "'", "‘", "'").Replace(full)
	if i := strings.IndexAny(full, ",|"); i > 0 {
		full = full[:i] // "Jane Doe, CISSP" / "Jane Doe | Acme"
	}
	if loc := reNameTail.FindStringIndex(full); loc != nil && loc[0] > 0 {
		full = full[:loc[0]] // "Jane Doe - CTO" / "Jane Doe at Acme"
	}
	var ws []string
	for _, w := range strings.Fields(names.Fold(full)) {
		w = strings.Trim(w, ".'’-")
		if w == "" || honorifics[strings.ReplaceAll(w, ".", "")] {
			continue
		}
		if strings.IndexFunc(w, func(r rune) bool { return !unicode.IsLetter(r) && r != '-' && r != '\'' }) >= 0 {
			return Name{}, false // digits or symbols: a handle, not a name
		}
		ws = append(ws, w)
	}
	if len(ws) < 2 || len(ws) > 5 || notFirstNames[ws[0]] || placeholderFirst[ws[0]] ||
		placeholderNames[strings.Join(ws, " ")] || placeholderNames[ws[0]+" "+ws[len(ws)-1]] {
		return Name{}, false
	}
	first, last := ws[0], ws[len(ws)-1]
	if len(first) < 2 || len(last) < 2 {
		return Name{}, false
	}
	return Name{Full: strings.TrimSpace(full), First: first, Last: last}, true
}

var roleRules = []struct {
	class string
	re    *regexp.Regexp
}{
	{"other", regexp.MustCompile(`(?i)security guard|security officer \(physical|sales engineer|hr administrator|office administrator|benefits administrator|social network|marketing analytics`)},
	{"security", regexp.MustCompile(`(?i)secur|pentest|penetration|offensive|appsec|infosec|soc analyst|red team|blue team|ciso|grc|threat`)},
	{"devops", regexp.MustCompile(`(?i)devops|devsecops|\bsre\b|site reliability|platform eng|infrastructure|cloud eng|cloud architect|release eng|build eng|kubernetes`)},
	{"data", regexp.MustCompile(`(?i)\bdata\b|machine learning|\bml\b|\bai\b|analytics|scientist|\bbi\b|database|\bdba\b`)},
	{"engineering", regexp.MustCompile(`(?i)engineer|developer|\bdev\b|programmer|software|architect|\bcto\b|tech lead|full.?stack|front.?end|back.?end|mobile|\bqa\b|test automation`)},
	{"it", regexp.MustCompile(`(?i)\bit\b|sysadmin|system administrator|systems admin|network|helpdesk|help desk|desktop support|\bcio\b|technology|technical support|administrator`)},
}

// RoleClass buckets a job title. Technical classes are resolved to code accounts first.
func RoleClass(title string) string {
	for _, r := range roleRules {
		if r.re.MatchString(title) {
			return r.class
		}
	}
	if strings.TrimSpace(title) == "" {
		return "unknown"
	}
	return "other"
}

// Technical reports whether a role class is worth prioritizing for code hunting.
func Technical(class string) bool {
	switch class {
	case "engineering", "devops", "data", "security", "it":
		return true
	}
	return false
}

// Pattern is an email local-part format.
type Pattern struct {
	ID    string
	Build func(first, last string) string
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, s)
}

func initial(s string) string {
	if s == "" {
		return ""
	}
	return string([]rune(s)[0])
}

// Patterns are the common corporate formats, most specific first.
var Patterns = []Pattern{
	{"{first}.{last}", func(f, l string) string { return f + "." + l }},
	{"{f}{last}", func(f, l string) string { return initial(f) + l }},
	{"{first}{last}", func(f, l string) string { return f + l }},
	{"{first}_{last}", func(f, l string) string { return f + "_" + l }},
	{"{f}.{last}", func(f, l string) string { return initial(f) + "." + l }},
	{"{first}{l}", func(f, l string) string { return f + initial(l) }},
	{"{first}-{last}", func(f, l string) string { return f + "-" + l }},
	{"{last}.{first}", func(f, l string) string { return l + "." + f }},
	{"{last}{f}", func(f, l string) string { return l + initial(f) }},
	{"{last}{first}", func(f, l string) string { return l + f }},
	{"{first}.{l}", func(f, l string) string { return f + "." + initial(l) }},
	{"{first}", func(f, l string) string { return f }},
	{"{last}", func(f, l string) string { return l }},
}

// Local builds the local part for a pattern id.
func Local(patternID string, n Name) string {
	f, l := clean(n.First), clean(n.Last)
	for _, p := range Patterns {
		if p.ID == patternID {
			return p.Build(f, l)
		}
	}
	return ""
}

// Match returns the pattern ids that produce local for name n.
func Match(local string, n Name) []string {
	local = strings.ToLower(local)
	if i := strings.Index(local, "+"); i > 0 {
		local = local[:i]
	}
	f, l := clean(n.First), clean(n.Last)
	var out []string
	for _, p := range Patterns {
		if p.Build(f, l) == local {
			out = append(out, p.ID)
		}
	}
	return out
}

// FormatVote is one inferred pattern with its support.
type FormatVote struct {
	Pattern string  `json:"pattern"`
	Count   int     `json:"count"`
	Share   float64 `json:"share"`
}

// InferFormat votes over (name, local-part) samples. Samples that match several
// patterns split their vote. Returns patterns sorted by support.
func InferFormat(samples map[string]Name) []FormatVote {
	votes := map[string]float64{}
	total := 0.0
	for local, n := range samples {
		ms := Match(local, n)
		if len(ms) == 0 {
			continue
		}
		total++
		for _, m := range ms {
			votes[m] += 1 / float64(len(ms))
		}
	}
	var out []FormatVote
	for p, v := range votes {
		out = append(out, FormatVote{Pattern: p, Count: int(v + 0.5), Share: v / total})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Share != out[j].Share {
			return out[i].Share > out[j].Share
		}
		return out[i].Pattern < out[j].Pattern
	})
	return out
}

var bots = regexp.MustCompile(`(?i)\[bot\]|dependabot|renovate|github-actions|actions@github|noreply@github\.com|greenkeeper|snyk-bot|semantic-release|^bot@|-bot@|^jenkins@|gitlab-ci|^ci@|^build@`)

// IsBot reports whether a git identity is automation.
func IsBot(name, email string) bool { return bots.MatchString(name) || bots.MatchString(email) }

var reNoreply = regexp.MustCompile(`(?i)^(?:\d+\+)?([a-z0-9-]+)@users\.noreply\.github\.com$`)

// NoreplyLogin extracts the GitHub login from a private noreply address.
func NoreplyLogin(email string) (string, bool) {
	m := reNoreply.FindStringSubmatch(strings.TrimSpace(email))
	if m == nil {
		return "", false
	}
	return strings.ToLower(m[1]), true
}

// roleLocals are local parts of shared mailboxes, not people.
var roleLocals = map[string]bool{}

func init() {
	for _, l := range strings.Fields(`info contact sales support help security privacy press media careers jobs hr admin
		webmaster hello legal abuse noreply no-reply marketing billing consulting training events team office enquiries
		inquiries partners partnership partnerships community newsletter social soc pentest bounty vdp accounts finance it
		ops orders service services customerservice customer feedback registration sponsors info-sec ir incident recruiting
		talent investors pr compliance dpo gdpr postmaster hostmaster helpdesk servicedesk notifications alerts donotreply
		do-not-reply mailer-daemon`) {
		roleLocals[l] = true
	}
}

// IsRoleAddress reports a shared mailbox (info@, it-support@, customer.service@):
// the local part without a +tag is a role word, or every [-_.] token is one.
func IsRoleAddress(addr string) bool {
	local, _, ok := strings.Cut(strings.ToLower(strings.TrimSpace(addr)), "@")
	if !ok || local == "" {
		return false
	}
	local, _, _ = strings.Cut(local, "+")
	if roleLocals[local] {
		return true
	}
	toks := strings.FieldsFunc(local, func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	if len(toks) == 0 {
		return false
	}
	for _, t := range toks {
		if !roleLocals[t] {
			return false
		}
	}
	return true
}

// reUnroutableHost matches email hosts that are placeholders or machine-local
// names, not mail domains.
var reUnroutableHost = regexp.MustCompile(`(?i)^(example\.(com|org|net)|localhost(\.localdomain)?|[^.]+|.*\.(local|localdomain|lan|internal|intranet|corp|private|home|home\.arpa|invalid|test|example))$`)

// IsUnroutableHost reports a placeholder or machine-local email host
// (you@example.com, dev@laptop.local, root@kali).
func IsUnroutableHost(host string) bool {
	return reUnroutableHost.MatchString(strings.TrimSpace(host))
}
