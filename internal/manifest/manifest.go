// Package manifest reads the package manifests, build files and people lists
// of a repository and returns what they say about people, published package
// names, container images and private registries.
//
// It is the only manifest reader in muncher (REVIEW.md C12). It is pure: it
// never executes a file, never touches the network, and never returns or
// logs a credential. Every format has a small strict reader of its own, so a
// shape it does not know yields nothing rather than a guess.
package manifest

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/panterasbook29/secretMuncher/internal/people"
)

// Hard caps. A manifest over MaxBytes is not read at all (a truncated JSON or
// TOML file would parse into a wrong answer), and each list in a Result holds
// at most MaxItems entries. Both cases add a Gap so the cut is never silent.
const (
	MaxBytes = 256 << 10
	MaxItems = 500
)

// Ident is one person (an address, optionally with a name) or one code
// account named by a manifest.
type Ident struct {
	// Name is the display name written next to the address, if any.
	Name string `json:"name,omitempty"`
	// Addr is the address after normAddr. Empty for a CODEOWNERS login.
	Addr string `json:"addr,omitempty"`
	// Login is a CODEOWNERS owner without the "@", lower case. A team or
	// group owner keeps its slash ("acme/security").
	Login string `json:"login,omitempty"`
	// Alias is a noreply address that a .mailmap line maps to Addr.
	Alias string `json:"alias,omitempty"`
	// Field says where the identity was found ("author", "maintainers",
	// "codeowners", "mailmap", ...).
	Field string `json:"field"`
}

// Name is a package name a manifest declares.
type Name struct {
	// Name is the registry key: exact case for npm, PEP 503 normalized for PyPI.
	Name string `json:"name"`
	// Display is the PyPI name as written, when it differs from Name.
	Display string `json:"display,omitempty"`
	// Registry is the private registry host this name publishes to
	// (package.json publishConfig.registry). Such a name must not be looked up
	// on the public registry as if it were the company's.
	Registry string `json:"registry,omitempty"`
	Field    string `json:"field"`
}

// Ref is a parsed container image reference.
type Ref struct {
	Host   string `json:"host"` // registry host[:port], "docker.io" by default
	Path   string `json:"path"` // repository path, "library/<name>" for official images
	Tag    string `json:"tag,omitempty"`
	Digest string `json:"digest,omitempty"`
	// Official marks a Docker Hub library image. It never belongs to the company.
	Official bool `json:"official,omitempty"`
	// Field is "from" for a base image (mostly third-party), or the publishing
	// evidence: "push", "build-push", "build", "metadata".
	Field string `json:"field"`
}

// String renders the reference as host/path[:tag][@digest].
func (r Ref) String() string {
	s := r.Host + "/" + r.Path
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

// Host is a private registry or package index host. It is a lead only. The
// URL path is never kept because some services put an access token there.
type Host struct {
	Host  string `json:"host"`            // host[:port], lower case
	Kind  string `json:"kind"`            // npm, pypi or docker
	Scope string `json:"scope,omitempty"` // npm scope without "@"
	Field string `json:"field"`
}

// Result is everything one manifest says.
type Result struct {
	People            []Ident `json:"people,omitempty"`
	NPM               []Name  `json:"npm,omitempty"`
	PyPI              []Name  `json:"pypi,omitempty"`
	Images            []Ref   `json:"images,omitempty"`
	PrivateRegistries []Host  `json:"private_registries,omitempty"`
	// Private is set when the manifest says it is never published
	// (package.json "private": true, the PyPI classifier
	// "Private :: Do Not Upload"). Its package names are then left out.
	Private bool `json:"private,omitempty"`
	// Publishes lists the registries a build file publishes to ("npm",
	// "pypi", "docker"), from workflow steps and commands.
	Publishes []string `json:"publishes,omitempty"`
	// Gaps explains anything not read: an oversized file or a capped list.
	Gaps []string `json:"gaps,omitempty"`
}

// Empty reports a result with nothing in it.
func (r Result) Empty() bool {
	return len(r.People) == 0 && len(r.NPM) == 0 && len(r.PyPI) == 0 && len(r.Images) == 0 &&
		len(r.PrivateRegistries) == 0 && !r.Private && len(r.Publishes) == 0 && len(r.Gaps) == 0
}

// Parse reads one file. path is the repository-relative path (either
// separator) and selects the format. An unknown or vendored path, or a file
// in a shape the reader does not know, gives an empty Result.
func Parse(path string, data []byte) Result {
	kind := Kind(path)
	if kind == "" || vendored(path) {
		return Result{}
	}
	if len(data) > MaxBytes {
		return Result{Gaps: []string{fmt.Sprintf("%s larger than %d bytes, not read", kind, MaxBytes)}}
	}
	text := strings.TrimPrefix(string(data), "\ufeff")
	b := newBuilder()
	switch kind {
	case KindPackageJSON:
		parsePackageJSON(b, text)
	case KindNpmrc:
		parseNpmrc(b, text)
	case KindPyproject:
		parsePyproject(b, text)
	case KindSetupPy:
		parseSetupPy(b, text)
	case KindSetupCfg:
		parseSetupCfg(b, text)
	case KindDockerfile:
		parseDockerfile(b, text)
	case KindWorkflow:
		parseWorkflow(b, text, true)
	case KindGitLabCI:
		parseWorkflow(b, text, false)
	case KindCodeowners:
		parseCodeowners(b, text)
	case KindPeople:
		parsePeopleList(b, text, peopleField(path))
	case KindMailmap:
		parseMailmap(b, text)
	}
	return b.result()
}

// builder collects items in order of appearance, deduplicates them and
// enforces MaxItems per list.
type builder struct {
	r      Result
	seen   map[string]int // dedupe key -> index in its list
	capped map[string]bool
}

func newBuilder() *builder {
	return &builder{seen: map[string]int{}, capped: map[string]bool{}}
}

func (b *builder) full(list string, n int) bool {
	if n < MaxItems {
		return false
	}
	if !b.capped[list] {
		b.capped[list] = true
		b.r.Gaps = append(b.r.Gaps, fmt.Sprintf("%s capped at %d entries", list, MaxItems))
	}
	return true
}

// person adds an address, with an optional name. Placeholder, noreply and
// bot addresses are dropped: they name no one.
func (b *builder) person(field, name, raw string) {
	addr, ok := normAddr(raw)
	if !ok || placeholderAddr(addr) || noreplyAddr(addr) {
		return
	}
	name = cleanName(name)
	if people.IsBot(name, addr) {
		return
	}
	b.addIdent(Ident{Name: name, Addr: addr, Field: field})
}

// alias adds a .mailmap pair: a real address and the noreply address it
// stands for.
func (b *builder) alias(name, raw, noreply string) {
	addr, ok := normAddr(raw)
	if !ok || placeholderAddr(addr) || noreplyAddr(addr) {
		return
	}
	name = cleanName(name)
	if people.IsBot(name, addr) {
		return // CI identities are mapped in .mailmap too
	}
	b.addIdent(Ident{Name: name, Addr: addr, Alias: noreply, Field: "mailmap"})
}

func (b *builder) login(field, login string) {
	b.addIdent(Ident{Login: login, Field: field})
}

func (b *builder) addIdent(id Ident) {
	key := "p\x00" + id.Addr + "\x00" + id.Login + "\x00" + id.Alias
	if i, ok := b.seen[key]; ok {
		if b.r.People[i].Name == "" {
			b.r.People[i].Name = id.Name
		}
		return
	}
	if b.full("people", len(b.r.People)) {
		return
	}
	b.seen[key] = len(b.r.People)
	b.r.People = append(b.r.People, id)
}

func (b *builder) npm(n Name) {
	key := "n\x00" + n.Name + "\x00" + n.Registry
	if _, ok := b.seen[key]; ok || b.full("npm", len(b.r.NPM)) {
		return
	}
	b.seen[key] = len(b.r.NPM)
	b.r.NPM = append(b.r.NPM, n)
}

func (b *builder) pypi(n Name) {
	key := "y\x00" + n.Name
	if _, ok := b.seen[key]; ok || b.full("pypi", len(b.r.PyPI)) {
		return
	}
	b.seen[key] = len(b.r.PyPI)
	b.r.PyPI = append(b.r.PyPI, n)
}

func (b *builder) image(r Ref) {
	key := "i\x00" + r.String() + "\x00" + r.Field
	if _, ok := b.seen[key]; ok || b.full("images", len(b.r.Images)) {
		return
	}
	b.seen[key] = len(b.r.Images)
	b.r.Images = append(b.r.Images, r)
}

// registry adds a private registry lead. A loopback host is a developer's
// local proxy (verdaccio, a local registry:2) and leads nowhere.
func (b *builder) registry(h Host) {
	if localHost(h.Host) {
		return
	}
	key := "r\x00" + h.Host + "\x00" + h.Kind + "\x00" + h.Scope
	if _, ok := b.seen[key]; ok || b.full("private_registries", len(b.r.PrivateRegistries)) {
		return
	}
	b.seen[key] = len(b.r.PrivateRegistries)
	b.r.PrivateRegistries = append(b.r.PrivateRegistries, h)
}

// localHost reports a host[:port] that names the developer's own machine or
// its container runtime.
func localHost(hp string) bool {
	bare, _, _ := strings.Cut(hp, ":")
	return bare == "localhost" || strings.HasSuffix(bare, ".localhost") || strings.HasPrefix(bare, "127.") ||
		bare == "0.0.0.0" || bare == "host.docker.internal" || bare == "host.containers.internal" ||
		bare == "kubernetes.docker.internal"
}

func (b *builder) publishes(kind string) {
	key := "u\x00" + kind
	if _, ok := b.seen[key]; ok {
		return
	}
	b.seen[key] = len(b.r.Publishes)
	b.r.Publishes = append(b.r.Publishes, kind)
}

// result drops the package names of a private manifest. The people in it are
// still facts about who wrote it.
func (b *builder) result() Result {
	if b.r.Private {
		b.r.NPM, b.r.PyPI = nil, nil
	}
	return b.r
}

// addrTrim is what normAddr strips from both ends: whitespace, brackets,
// separators, and straight and typographic quotes.
const addrTrim = " \t\r\n<>\"'()[],;:\u201c\u201d\u2018\u2019\u00ab\u00bb"

// normAddr lower-cases an address, strips surrounding quotes, brackets and a
// trailing dot on the host, and validates what is left.
//
// The spelling comes from people.NormAddr, so the same address is written the
// same way wherever it is read. A manifest is a noisier source than a commit
// author line, so validAddr then applies the stricter rules of this package.
func normAddr(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "mailto:")
	for {
		t := strings.TrimRight(strings.Trim(s, addrTrim), ".")
		if t == s {
			break
		}
		s = t
	}
	a, ok := people.NormAddr(s)
	if !ok || !validAddr(a) {
		return "", false
	}
	return a, true
}

// validAddr accepts the plain ASCII addresses people actually use. Anything
// with a slash, colon, brace or space (a URL, a template) fails.
func validAddr(s string) bool {
	if len(s) > 254 {
		return false
	}
	local, host, ok := strings.Cut(s, "@")
	if !ok || strings.Contains(host, "@") || local == "" || len(local) > 64 {
		return false
	}
	if local[0] == '.' || local[len(local)-1] == '.' || strings.Contains(local, "..") {
		return false
	}
	for _, r := range local {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("._+'-", r)) {
			return false
		}
	}
	return validDomain(host)
}

// validDomain accepts a lower-case DNS name with at least two labels and an
// alphabetic (or punycode) top-level label.
func validDomain(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	if strings.HasPrefix(tld, "xn--") {
		return true
	}
	if len(tld) < 2 {
		return false
	}
	for _, r := range tld {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return true
}

// placeholderLocals are local parts copied from templates and docs.
var placeholderLocals = map[string]bool{}

// placeholderHosts are template domains. They are matched as whole
// registrable domains, never as substrings, so a real "acmecompany.com" or
// "ghost.com" survives.
var placeholderHosts = map[string]bool{"domain.com": true, "email.com": true, "company.com": true,
	"somewhere.com": true, "host.com": true, "mydomain.com": true, "my-domain.com": true, "mycompany.com": true,
	"my-company.com": true, "foo.com": true, "bar.com": true, "foobar.com": true}

// placeholderLabelPrefixes start a host label that only a template writes
// ("yourdomain.com", "your-company.io", "mail.yourorg.net"). A bare "your"
// prefix is not on the list because real brands use it.
var placeholderLabelPrefixes = []string{"yourdomain", "your-domain", "yourcompany", "your-company", "yourorg",
	"your-org", "yoursite", "your-site", "yourname", "your-name", "youremail", "your-email", "yourhost",
	"your-host", "yourproject", "your-project", "mydomain", "my-domain"}

func init() {
	for _, l := range strings.Fields(`you your yourname your.name your_name your-name youremail your.email your_email
		your-email yourmail email mail user username name me foo foobar test example author maintainer someone
		somebody firstname.lastname first.last firstname lastname nobody none todo xxx`) {
		placeholderLocals[l] = true
	}
}

// placeholderAddr reports a template address (you@example.com,
// your-email@yourdomain.com, __AUTHOR_EMAIL__@corp.io, dev@laptop.local).
func placeholderAddr(addr string) bool {
	local, host, _ := strings.Cut(addr, "@")
	if placeholderLocals[local] || isTemplate(local) || people.IsUnroutableHost(host) {
		return true
	}
	labels := strings.Split(host, ".")
	if len(labels) >= 2 && placeholderHosts[strings.Join(labels[len(labels)-2:], ".")] {
		return true
	}
	for _, l := range labels {
		for _, p := range placeholderLabelPrefixes {
			if strings.HasPrefix(l, p) {
				return true
			}
		}
	}
	return false
}

// noreplyAddr reports an address nobody reads: forge noreply addresses and
// noreply mailboxes. A .mailmap may still name one as an alias.
func noreplyAddr(addr string) bool {
	local, host, _ := strings.Cut(addr, "@")
	switch local {
	case "noreply", "no-reply", "donotreply", "do-not-reply", "no_reply":
		return true
	}
	for _, l := range strings.Split(host, ".") {
		if l == "noreply" || l == "no-reply" {
			return true
		}
	}
	return false
}

// forgeNoreply reports a GitHub or GitLab per-user noreply address, the only
// kind a .mailmap alias is kept for.
func forgeNoreply(addr string) bool {
	return strings.HasSuffix(addr, "@users.noreply.github.com") || strings.HasSuffix(addr, "@users.noreply.gitlab.com")
}

// nameTrim is what cleanName strips from both ends of a display name.
const nameTrim = " \t\r\n\"'`,;:\u201c\u201d\u2018\u2019\u00ab\u00bb"

// cleanName returns a display name fit to store, or "" when the text is a
// template, a URL, a placeholder or garbage.
func cleanName(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = strings.Trim(s, nameTrim)
	if s == "" || len(s) > 100 || !utf8.ValidString(s) || isTemplate(s) || people.IsPlaceholderName(s) {
		return ""
	}
	if strings.ContainsAny(s, "@<>/\\{}$%|=\ufffd") {
		return ""
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return ""
		}
	}
	return s
}

// templateMarks are substrings of template placeholders: mustache, shell and
// GitHub expressions, ERB, Jinja, and "your-..." prompts.
var templateMarks = []string{"{{", "}}", "${", "$(", "<%", "%>", "{%", "%}", "<your", "[your", "your-", "your_",
	"your ", "yourname", "youremail", "yourcompany", "yourproject", "cookiecutter."}

// isTemplate reports a value that is a placeholder rather than data.
func isTemplate(s string) bool {
	l := strings.ToLower(s)
	for _, m := range templateMarks {
		if strings.Contains(l, m) {
			return true
		}
	}
	if strings.HasPrefix(l, "$") {
		return true
	}
	// __NAME__, %NAME%, @NAME@ (autoconf) wrappers.
	for _, w := range []string{"__", "%", "@"} {
		if len(s) > 2*len(w) && strings.HasPrefix(s, w) && strings.HasSuffix(s, w) {
			return true
		}
	}
	return false
}

// splitPerson splits "Name <addr> (url)", "Name (addr)", "addr" or
// "Name addr" into a name and a raw address. The url part of the npm person
// form is ignored. The address is unvalidated.
func splitPerson(s string) (name, addr string) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '<'); i >= 0 {
		j := strings.IndexByte(s[i:], '>')
		if j < 0 {
			return "", ""
		}
		return s[:i], s[i+1 : i+j]
	}
	if i := strings.IndexByte(s, '('); i >= 0 {
		if j := strings.IndexByte(s[i:], ')'); j > 0 {
			if inner := s[i+1 : i+j]; strings.Contains(inner, "@") {
				return s[:i], inner
			}
			s = strings.TrimSpace(s[:i]) // "Name (https://site)" has no address
		}
	}
	f := strings.Fields(s)
	if len(f) == 0 {
		return "", ""
	}
	last := f[len(f)-1]
	if !strings.Contains(last, "@") {
		return s, ""
	}
	return strings.Join(f[:len(f)-1], " "), last
}

// lines splits text into lines, dropping CR line ends.
func lines(text string) []string {
	ls := strings.Split(text, "\n")
	for i, l := range ls {
		ls[i] = strings.TrimSuffix(l, "\r")
	}
	return ls
}
