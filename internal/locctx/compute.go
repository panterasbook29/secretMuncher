package locctx

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Sizes of the stored snippets and of the windows searched (bytes or lines).
const (
	clipBefore   = 240      // Line: bytes kept before the value
	clipAfter    = 160      // Line: bytes kept after the value
	clipAround   = 240      // each Prev/Next line
	aroundLines  = 3        // Prev/Next line count
	awsLines     = 5        // AWSNearby window, lines each side
	maxKeys      = 50       // Keys kept
	keyPrefixMax = 512      // bytes before a value searched for its key name
	pemWindow    = 32 << 10 // text after a swallowed BEGIN marker searched for a key body
	pemMinBody   = 64       // base64 body chars that make a key
	scriptMax    = 64 << 10 // sibling scripts read for Keygen
	maxCertNames = 50
	sniffBytes   = 8000 // bytes sniffed for the blob kind
	runHeadLen   = 16
	wrapMinWidth = 40 // narrowest line of a wrapped base64 block
)

// Blob kinds.
const (
	KindText    = "text"
	KindUTF16   = "utf16"
	KindBinary  = "binary"
	KindTooBig  = "too_big"
	KindMissing = "missing"
)

func compute(in Input) Ctx {
	switch {
	case in.Missing:
		return fileCtx(Ctx{Kind: KindMissing}, in)
	case in.TooBig:
		return fileCtx(Ctx{Kind: KindTooBig}, in)
	case in.Blob == nil:
		return fileCtx(Ctx{}, in) // blob unknown
	}
	return NewDoc(in.Blob).Compute(in)
}

// RescuedPEM returns the private key block that follows a value ending at a
// swallowed BEGIN ... PRIVATE KEY marker (Ctx.PEMAfterKey true): the text from
// that marker through its END marker, as it appears in the (decoded) blob,
// and the 1-based line the block starts on. "" when there is none.
func RescuedPEM(in Input) (string, int) {
	if in.Missing || in.TooBig || in.Blob == nil {
		return "", 0
	}
	return NewDoc(in.Blob).RescuedPEM(in)
}

// Doc is one blob decoded once, so the contexts of many values in it share
// the decoding, line splitting and per-line work. Not safe for concurrent use.
type Doc struct {
	raw    []byte
	kind   string
	text   string // decoded text; "" for binary blobs
	starts []int  // byte offset of each line in text (lazy)
	marks  []mark // armor markers (lazy)
	marked bool
	has40  map[int]bool         // line -> holds a 40-char [A-Za-z0-9/+] token
	runs   map[int][][2]int     // line -> maximal in-line runs already measured
	blocks map[[3]int]runResult // (line, start, end) of a line's part of a wrapped run -> the run
	inline map[int][]lineMark   // line -> armor markers anywhere on it
	ssh    map[int][][2]int     // line -> spans of SSH public key fields
}

// NewDoc sniffs and decodes a blob (UTF-16 is decoded to UTF-8).
func NewDoc(blob []byte) *Doc {
	d := &Doc{raw: blob, kind: kindOf(blob)}
	switch d.kind {
	case KindText:
		d.text = strings.TrimPrefix(string(blob), "\uFEFF")
	case KindUTF16:
		d.text = decodeUTF16(blob)
	}
	return d
}

// Kind is the blob kind: text, utf16 or binary.
func (d *Doc) Kind() string { return d.kind }

// Text is the decoded text ("" for binary blobs).
func (d *Doc) Text() string { return d.text }

// Compute derives the context of one location in this blob. in.Blob,
// in.TooBig and in.Missing are ignored.
func (d *Doc) Compute(in Input) Ctx {
	c := Ctx{Kind: d.kind}
	switch strings.ToLower(path.Ext(in.File)) {
	case ".b64", ".base64", ".hex":
		c.B64Head = latin1(d.raw[:min(8, len(d.raw))])
	}
	c = fileCtx(c, in)
	if d.text == "" {
		return c
	}
	loc, ok := d.locate(in)
	if !ok {
		return c
	}
	L := d.line(loc.prim)
	c.Literal = loc.literal
	c.Line = clip(L, loc.j, loc.n)
	for i := max(0, loc.prim-aroundLines); i < loc.prim; i++ {
		c.Prev = append(c.Prev, clipHead(d.line(i), clipAround))
	}
	for i := loc.prim + 1; i < min(d.nlines(), loc.prim+1+aroundLines); i++ {
		c.Next = append(c.Next, clipHead(d.line(i), clipAround))
	}
	if loc.literal {
		for _, o := range loc.occ {
			if len(c.Keys) == maxKeys {
				break
			}
			c.Keys = append(c.Keys, keyBefore(d.line(o.line)[:o.col]))
		}
		if !loc.multi {
			c.RunLen, c.RunHead = d.runAround(loc.prim, loc.j, loc.n, strings.TrimSpace(L) == loc.needle)
		}
		c.SSHField = d.sshField(loc.prim, L, loc.needle)
	}
	c.Armor = d.armorAt(loc.prim, L, loc.j, loc.j+loc.n)
	c.AWSNearby = d.awsNear(loc.prim)
	if _, _, has, ok := d.pemAfter(loc); ok {
		c.PEMAfterKey = &has
	}
	return c
}

// RescuedPEM is the package-level RescuedPEM for a decoded blob.
func (d *Doc) RescuedPEM(in Input) (string, int) {
	if d.text == "" {
		return "", 0
	}
	loc, ok := d.locate(in)
	if !ok {
		return "", 0
	}
	block, start, has, ok := d.pemAfter(loc)
	if !ok || !has {
		return "", 0
	}
	return block, d.lineOf(start) + 1
}

// fileCtx fills the fields that need no blob: vendored directory, and for
// private keys the sibling key generator and certificate names.
func fileCtx(c Ctx, in Input) Ctx {
	c.VendorDir = vendorDir(in.File, in.HasLicense)
	if rePrivateKey.MatchString(in.Value) || rePrivateKey.MatchString(in.Match) {
		c.Keygen = keygen(in)
		c.CertNames = certNames(in)
	}
	return c
}

// rePrivateKey gates the sibling-file work (Keygen, CertNames) to private
// keys, the only findings that use it.
var rePrivateKey = regexp.MustCompile(`(?i)PRIVATE KEY`)

// ---- blob kind and decoding ----

func kindOf(b []byte) string {
	if len(b) >= 2 && (b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff) {
		return KindUTF16
	}
	head := b[:min(len(b), sniffBytes)]
	if bytes.IndexByte(head, 0) < 0 {
		return KindText
	}
	ev, od := nulParity(head)
	n := float64(max(1, len(head)/2))
	fe, fo := float64(ev)/n, float64(od)/n
	if (fo >= 0.3 && fe < 0.05) || (fe >= 0.3 && fo < 0.05) {
		return KindUTF16
	}
	return KindBinary
}

// nulParity counts NUL bytes at even and odd offsets.
func nulParity(b []byte) (even, odd int) {
	for i, c := range b {
		if c == 0 {
			if i%2 == 0 {
				even++
			} else {
				odd++
			}
		}
	}
	return even, odd
}

// decodeUTF16 decodes by BOM, else by where the NUL bytes of ASCII text fall
// (odd offsets: little endian).
func decodeUTF16(b []byte) string {
	le := true
	switch {
	case len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe:
		b = b[2:]
	case len(b) >= 2 && b[0] == 0xfe && b[1] == 0xff:
		b, le = b[2:], false
	default:
		ev, od := nulParity(b[:min(len(b), sniffBytes)])
		le = od >= ev
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		if le {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		} else {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		}
	}
	return strings.TrimPrefix(string(utf16.Decode(u)), "\uFEFF")
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// ---- lines ----

func (d *Doc) split() {
	if d.starts != nil {
		return
	}
	d.starts = []int{0}
	for i := 0; ; {
		k := strings.IndexByte(d.text[i:], '\n')
		if k < 0 {
			break
		}
		i += k + 1
		d.starts = append(d.starts, i)
	}
}

func (d *Doc) nlines() int {
	d.split()
	return len(d.starts)
}

// line returns line i without its line ending.
func (d *Doc) line(i int) string {
	d.split()
	end := len(d.text)
	if i+1 < len(d.starts) {
		end = d.starts[i+1] - 1
	}
	return strings.TrimSuffix(d.text[d.starts[i]:end], "\r")
}

// lineOf returns the line holding text offset off.
func (d *Doc) lineOf(off int) int {
	d.split()
	return sort.SearchInts(d.starts, off+1) - 1
}

// clip keeps clipBefore bytes before and clipAfter after the n bytes at j,
// on rune boundaries.
func clip(L string, j, n int) string {
	a, b := max(0, j-clipBefore), min(len(L), j+n+clipAfter)
	for a < j && !utf8.RuneStart(L[a]) {
		a++
	}
	for b < len(L) && b > j+n && !utf8.RuneStart(L[b]) {
		b--
	}
	return L[a:b]
}

func clipHead(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// ---- locating the value ----

type pos struct{ line, col int }

type location struct {
	prim    int    // primary line
	j, n    int    // byte offset and length of needle on the primary line
	needle  string // first line of the value (or of the match when not literal)
	literal bool   // the value itself was found
	multi   bool   // the value spans lines
	occ     []pos  // occurrences of the value, for Keys
	off     int    // text offset of the located occurrence
	full    string // the located text (value, or match when not literal)
}

// maxOcc bounds the occurrences of one value collected from a blob.
const maxOcc = maxKeys

// locate finds the value's line: the scanner's line when it holds the value,
// else the first occurrence. When the value is not in the text (decoded by
// the scanner), the gitleaks match text is used to find the line instead.
func (d *Doc) locate(in Input) (location, bool) {
	if val := strings.TrimSpace(in.Value); val != "" {
		if loc, ok := d.find(val, in.Line); ok {
			loc.literal = true
			return loc, true
		}
	}
	m := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(in.Match), "…"))
	if first, _, _ := strings.Cut(m, "\n"); len(strings.TrimSpace(first)) >= 8 {
		if loc, ok := d.find(m, in.Line); ok {
			loc.occ = nil
			return loc, true
		}
	}
	return location{}, false
}

func (d *Doc) find(val string, line int) (location, bool) {
	first, _, multi := strings.Cut(val, "\n")
	first = strings.TrimSuffix(first, "\r")
	loc := location{needle: first, n: len(first), multi: multi, full: val}
	offs := []int{}
	for i := 0; len(offs) < maxOcc; {
		k := strings.Index(d.text[i:], val)
		if k < 0 {
			break
		}
		offs = append(offs, i+k)
		i += k + len(val)
	}
	if len(offs) == 0 {
		return loc, false
	}
	for _, off := range offs {
		ln := d.lineOf(off)
		loc.occ = append(loc.occ, pos{ln, off - d.starts[ln]})
	}
	want := line - 1
	pick := 0
	if multi {
		// A multi-line value is placed by its offset: the occurrence that
		// starts on the scanner's line, else the first.
		for i, o := range loc.occ {
			if o.line == want {
				pick = i
				break
			}
		}
		loc.occ = loc.occ[pick : pick+1]
		loc.prim, loc.j, loc.off = loc.occ[0].line, loc.occ[0].col, offs[pick]
		return loc, true
	}
	if want >= 0 && want < d.nlines() {
		if j := strings.Index(d.line(want), first); j >= 0 {
			loc.prim, loc.j, loc.off = want, j, d.starts[want]+j
			return loc, true
		}
	}
	loc.prim, loc.j, loc.off = loc.occ[0].line, loc.occ[0].col, offs[0]
	return loc, true
}

// ---- key names ----

var (
	reXMLTag    = regexp.MustCompile(`<(\w[\w.-]*)[^>]*>\s*$`)
	reLastIdent = regexp.MustCompile(`([A-Za-z_][\w.-]*)\W{0,4}$`)
)

// keyBefore names the key a value is assigned to from the text before it: an
// XML tag, else the last identifier followed by at most 4 non-word chars.
func keyBefore(prefix string) string {
	if len(prefix) > keyPrefixMax {
		prefix = prefix[len(prefix)-keyPrefixMax:]
	}
	if m := reXMLTag.FindStringSubmatch(prefix); m != nil {
		return m[1]
	}
	if m := reLastIdent.FindStringSubmatch(prefix); m != nil {
		return m[1]
	}
	return ""
}

// ---- encoded runs ----

func isRun(b byte) bool {
	return isB64(b) || b == '=' || b == '_' || b == '-'
}

func isB64(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '+' || b == '/'
}

func allB64(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isB64(s[i]) {
			return false
		}
	}
	return true
}

// blockLine is a full line of a wrapped base64 block: only [A-Za-z0-9+/]
// (padding ends a block) and at least wrapMinWidth long.
func blockLine(t string) bool { return len(t) >= wrapMinWidth && allB64(t) }

// trailingRun is the length of the run of isRun bytes ending t.
func trailingRun(t string) int {
	k := len(t)
	for k > 0 && isRun(t[k-1]) {
		k--
	}
	return len(t) - k
}

func leadingRun(t string) int {
	k := 0
	for k < len(t) && isRun(t[k]) {
		k++
	}
	return k
}

// crossOK reports whether a run continues from the end of line a (trimmed)
// to the start of line b: a is a full block line as wide as the block's other
// full lines, or a header line ending in plain base64 followed by a full
// block line. Armor marker lines never join a run, and neither does a line
// below whose leading run is not plain base64 (KEY=VALUE, snake_case): a
// secret assigned right under an unarmored block is not a slice of it.
func crossOK(a, b string, width *int) bool {
	if a == "" || b == "" || !isRun(a[len(a)-1]) || !isRun(b[0]) {
		return false
	}
	if strings.HasSuffix(a, "----") || strings.HasPrefix(b, "----") {
		return false // armor marker lines are not part of the body
	}
	if lead := strings.TrimRight(b[:leadingRun(b)], "="); lead == "" || !allB64(lead) {
		return false
	}
	if blockLine(a) {
		if *width == 0 {
			*width = len(a)
		}
		return len(a) == *width
	}
	return allB64(a[len(a)-trailingRun(a):]) && blockLine(b)
}

type seg struct{ line, s, e int }

type runResult struct {
	n    int
	head string
}

// inlineRun expands the n bytes at j of line prim to the maximal run of
// isRun bytes around them (memoized per line, for many values in one run).
func (d *Doc) inlineRun(prim int, L string, j, n int) (int, int) {
	s, e := j, j+n
	if allRun(L[s:e]) {
		for _, r := range d.runs[prim] {
			if s >= r[0] && e <= r[1] {
				return r[0], r[1]
			}
		}
	}
	for s > 0 && isRun(L[s-1]) {
		s--
	}
	for e < len(L) && isRun(L[e]) {
		e++
	}
	if allRun(L[s:e]) { // a value with other chars inside is not a run to reuse
		if d.runs == nil {
			d.runs = map[int][][2]int{}
		}
		d.runs[prim] = append(d.runs[prim], [2]int{s, e})
	}
	return s, e
}

// runAround measures the maximal [A-Za-z0-9+/=_-] run holding the n bytes at
// j of line prim. A run that reaches the edge of its line continues over the
// lines of a wrapped base64 block (equal-width lines of plain base64), unless
// the value is its whole run on the line: the whole line (one token per line
// is a list, not a block) or a token delimited on both sides, which is not a
// slice of the lines around it however wide they are.
// RunHead is the first runHeadLen bytes of the whole run.
func (d *Doc) runAround(prim, j, n int, standalone bool) (int, string) {
	L := d.line(prim)
	s, e := d.inlineRun(prim, L, j, n)
	if standalone || e-s == n {
		return e - s, clipHead(L[s:e], runHeadLen)
	}
	if r, ok := d.blocks[[3]int{prim, s, e}]; ok {
		return r.n, r.head
	}
	total := e - s
	var back, fwd []seg
	width := 0
	if strings.TrimSpace(L[:s]) == "" {
		for cur := prim; cur > 0; cur-- {
			al := d.line(cur - 1)
			a, b := strings.TrimSpace(al), strings.TrimSpace(d.line(cur))
			if !crossOK(a, b, &width) {
				break
			}
			r := trailingRun(a)
			end := strings.Index(al, a) + len(a)
			back = append(back, seg{cur - 1, end - r, end})
			total += r
			if !blockLine(a) {
				break
			}
		}
	}
	if strings.TrimSpace(L[e:]) == "" {
		for cur := prim; cur+1 < d.nlines(); cur++ {
			bl := d.line(cur + 1)
			a, b := strings.TrimSpace(d.line(cur)), strings.TrimSpace(bl)
			if !crossOK(a, b, &width) {
				break
			}
			r := leadingRun(b)
			start := strings.Index(bl, b)
			fwd = append(fwd, seg{cur + 1, start, start + r})
			total += r
			if r < len(b) || !blockLine(b) {
				break
			}
		}
	}
	segs := make([]seg, 0, len(back)+1+len(fwd))
	for i := len(back) - 1; i >= 0; i-- {
		segs = append(segs, back[i])
	}
	segs = append(segs, seg{prim, s, e})
	segs = append(segs, fwd...)
	var head strings.Builder
	for _, g := range segs {
		if head.Len() >= runHeadLen {
			break
		}
		part := d.line(g.line)[g.s:g.e]
		head.WriteString(part[:min(len(part), runHeadLen-head.Len())])
	}
	res := runResult{total, head.String()}
	if len(segs) > 1 {
		// Every value in this block gets the same run: measure it once.
		if d.blocks == nil {
			d.blocks = map[[3]int]runResult{}
		}
		for _, g := range segs {
			d.blocks[[3]int{g.line, g.s, g.e}] = res
		}
	}
	return res.n, res.head
}

func allRun(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isRun(s[i]) {
			return false
		}
	}
	return true
}

// ---- armor ----

type mark struct {
	line  int
	begin bool
	label string
}

var (
	// reMarkLine: a line that starts with an armor marker (the reference
	// anchoring: markers inside code strings do not count).
	reMarkLine = regexp.MustCompile(`^\s*(?:-----(?:BEGIN|END) [A-Z0-9 _-]+?-----|---- (?:BEGIN|END) SSH2 PUBLIC KEY ----)`)
	reMarkAny  = regexp.MustCompile(`-----(BEGIN|END) ([A-Z0-9 _-]+?)-----|---- (BEGIN|END) (SSH2 PUBLIC KEY) ----`)
)

func markOf(m []string) (begin bool, label string) {
	if m[1] != "" {
		return m[1] == "BEGIN", strings.TrimSpace(m[2])
	}
	return m[3] == "BEGIN", m[4]
}

// scanMarks records the markers of every line that starts with one (all
// markers on such a line, in order, so a one-line block closes itself).
func (d *Doc) scanMarks() {
	if d.marked {
		return
	}
	d.marked = true
	for i := 0; i < d.nlines(); i++ {
		l := d.line(i)
		t := strings.TrimLeft(l, " \t")
		if !strings.HasPrefix(t, "-----") && !strings.HasPrefix(t, "---- ") {
			continue
		}
		if !reMarkLine.MatchString(l) {
			continue
		}
		for _, m := range reMarkAny.FindAllStringSubmatch(l, -1) {
			b, lbl := markOf(m)
			d.marks = append(d.marks, mark{i, b, lbl})
		}
	}
}

// lineMark is an armor marker at bytes [start, end) of a line.
type lineMark struct {
	start, end int
	begin      bool
	label      string
}

// lineMarks returns the armor markers anywhere on line i (memoized: a long
// line is scanned once, however many values it holds).
func (d *Doc) lineMarks(i int, L string) []lineMark {
	if ms, ok := d.inline[i]; ok {
		return ms
	}
	var ms []lineMark
	if strings.Contains(L, "----") {
		for _, m := range reMarkAny.FindAllStringSubmatchIndex(L, -1) {
			b, lbl := markOf(submatches(L, m))
			ms = append(ms, lineMark{m[0], m[1], b, lbl})
		}
	}
	if d.inline == nil {
		d.inline = map[int][]lineMark{}
	}
	d.inline[i] = ms
	return ms
}

// armorAt returns the label of the BEGIN block enclosing bytes [j, jend) of
// line prim: opened before the value (on an earlier line, or earlier on the
// same line outside any quoted string) and closed by an END marker after it.
func (d *Doc) armorAt(prim int, L string, j, jend int) string {
	d.scanMarks()
	idx := sort.Search(len(d.marks), func(i int) bool { return d.marks[i].line >= prim })
	state := ""
	if idx > 0 && d.marks[idx-1].begin {
		state = d.marks[idx-1].label
	}
	same := d.lineMarks(prim, L)
	// Only the last marker before the value on its own line matters.
	last := -1
	for k, m := range same {
		if m.end > j {
			break
		}
		last = k
	}
	if last >= 0 {
		switch m := same[last]; {
		case !m.begin:
			state = ""
		case !armorBodyBefore(L[m.end:j]):
			state = "" // the marker is in another string, or in prose, on this line
		default:
			state = m.label
		}
	}
	if state == "" {
		return ""
	}
	for _, m := range same {
		if m.start >= jend {
			if m.begin {
				return ""
			}
			return state
		}
	}
	for _, m := range d.marks[idx:] {
		if m.line > prim {
			if m.begin {
				return ""
			}
			return state
		}
	}
	return "" // never closed
}

// armorBodyBefore reports whether s, the text between a BEGIN marker and the
// value on the same line, reads as the start of that block's body (a block
// flattened into one string): escaped line breaks (\n, \r, \r\n, or doubly
// escaped) separating blank, armor header and base64 lines, and base64 right
// before the value. A quote or prose in between means the marker belongs to
// something else. It stops at the first such byte.
func armorBodyBefore(s string) bool {
	for i := 0; ; {
		start := i
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		for i < len(s) && (isB64(s[i]) || s[i] == '=') {
			i++
		}
		if i == len(s) {
			return true // the value continues this body line
		}
		k := i
		for k+1 < len(s) && (s[k] == ' ' || s[k] == '\t' || s[k] == '\\' && s[k+1] == '\\') {
			k++
		}
		if n := escBreakLen(s, k); n > 0 {
			i = k + n // a base64 or blank line, then an escaped break
			continue
		}
		// Not a body line: only a complete (and short) armor header line may pass.
		h := s[start:min(len(s), start+maxHeaderLine)]
		j, next := pemLineEnd(h, 0)
		if j == len(h) || !rePEMHeaderLine.MatchString(h[:j]) {
			return false
		}
		i = start + next
	}
}

// maxHeaderLine bounds an armor header line (Comment:, Version:) in bytes.
const maxHeaderLine = 1024

// escBreakLen is the length of the escaped line break (\r\n, \n or \r) at
// s[k:], 0 if there is none.
func escBreakLen(s string, k int) int {
	switch {
	case strings.HasPrefix(s[k:], `\r\n`):
		return 4
	case strings.HasPrefix(s[k:], `\n`), strings.HasPrefix(s[k:], `\r`):
		return 2
	}
	return 0
}

func submatches(s string, idx []int) []string {
	out := make([]string, len(idx)/2)
	for i := range out {
		if idx[2*i] >= 0 {
			out[i] = s[idx[2*i]:idx[2*i+1]]
		}
	}
	return out
}

// ---- SSH public key field ----

var reSSHKey = regexp.MustCompile(`(?:^|[\s"'=:,\[(])(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+|sk-\S+@openssh\.com)\s+(\S+)`)

// sshField reports whether needle lies in the key field of an OpenSSH public
// key on line prim: after a key type at the line start (any field), or after
// a key type elsewhere on the line when the field is an SSH key blob (AAAA…).
func (d *Doc) sshField(prim int, L, needle string) bool {
	spans, ok := d.ssh[prim]
	if !ok {
		if strings.Contains(L, "ssh-") || strings.Contains(L, "ecdsa-sha2-") || strings.Contains(L, "sk-") {
			for _, m := range reSSHKey.FindAllStringSubmatchIndex(L, -1) {
				field := L[m[4]:m[5]]
				if m[2] == 0 || strings.HasPrefix(field, "AAAA") && leadingB64(field) >= 16 {
					spans = append(spans, [2]int{m[4], m[5]})
				}
			}
		}
		if d.ssh == nil {
			d.ssh = map[int][][2]int{}
		}
		d.ssh[prim] = spans
	}
	if needle == "" || len(spans) == 0 {
		return false
	}
	for _, sp := range spans {
		if strings.Contains(L[sp[0]:sp[1]], needle) {
			return true
		}
	}
	return false
}

func leadingB64(s string) int {
	k := 0
	for k < len(s) && isB64(s[k]) {
		k++
	}
	return k
}

// ---- AWS secret nearby ----

// awsNear reports a 40-char [A-Za-z0-9/+] token within awsLines of line prim.
func (d *Doc) awsNear(prim int) bool {
	if d.has40 == nil {
		d.has40 = map[int]bool{}
	}
	for i := max(0, prim-awsLines); i < min(d.nlines(), prim+awsLines+1); i++ {
		h, ok := d.has40[i]
		if !ok {
			h = hasToken40(d.line(i))
			d.has40[i] = h
		}
		if h {
			return true
		}
	}
	return false
}

func isAWSChar(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '+' || b == '/'
}

// hasToken40 reports a maximal [A-Za-z0-9/+] run of exactly 40 bytes.
func hasToken40(l string) bool {
	n := 0
	for i := 0; i <= len(l); i++ {
		if i < len(l) && isAWSChar(l[i]) {
			n++
			continue
		}
		if n == 40 {
			return true
		}
		n = 0
	}
	return false
}

// ---- PEM body after a swallowed BEGIN marker ----

var (
	reBeginPKEnd = regexp.MustCompile(`(?i)-----\s*BEGIN(?:[ A-Z0-9_]|-[A-Z0-9_]){0,100}PRIVATE KEY(?: BLOCK)?\s*-----\s*$`)
	// reMarkerAny: the next armor marker of any label, BEGIN or END.
	reMarkerAny = regexp.MustCompile(`(?i)-----\s*(BEGIN|END)(?:[ A-Z0-9_]|-[A-Z0-9_]){0,100}-----`)
	// rePEMHeaderLine: an armor header line (Proc-Type:, DEK-Info:, Comment:,
	// Version:); base64 never holds a colon. Whole lines, as the report's PEM
	// rules strip them, so a "..." in a comment does not elide the key.
	rePEMHeaderLine = regexp.MustCompile(`(?m)^[ \t]*[A-Za-z][A-Za-z0-9-]*[ \t]*:.*$`)
	rePGPCRC        = regexp.MustCompile(`(?m)^[ \t]*=[A-Za-z0-9+/]{4}[ \t]*$`)
	reBodyRun       = regexp.MustCompile(`[A-Za-z0-9+/=]{16,}`)
	pemUnescape     = strings.NewReplacer(`\r\n`, "\n", `\n`, "\n", `\r`, "\n", `\t`, "", `"`, "", `'`, "")
)

// pemAfter applies when the located text ends at a BEGIN ... PRIVATE KEY
// marker (a scanner match that stopped at the next block's marker). It
// returns the key block that follows (from that marker through its END
// marker, or through its last body line when no END follows), the text
// offset of the marker, and whether the block holds a key: at least
// pemMinBody base64 body chars once escapes, quotes, armor header lines and
// PGP checksums are removed, with no "..." elision. The body ends at the
// first armor marker after the value: an END closes the block, a BEGIN (of a
// certificate, say) starts another one and is never taken for this key.
func (d *Doc) pemAfter(loc location) (block string, start int, has, ok bool) {
	m := reBeginPKEnd.FindStringIndex(loc.full)
	if m == nil {
		return "", 0, false, false
	}
	start = loc.off + m[0]
	after := loc.off + len(loc.full)
	if after > len(d.text) {
		return "", 0, false, false
	}
	win := d.text[after:min(len(d.text), after+pemWindow)]
	region, end := win, -1
	if mk := reMarkerAny.FindStringSubmatchIndex(win); mk != nil {
		region = win[:mk[0]]
		if strings.EqualFold(win[mk[2]:mk[3]], "END") {
			end = mk[1]
		}
	}
	if end < 0 {
		// No END marker (a truncated file, or the next block starts): the
		// key is the run of base64 lines right after the marker.
		region = region[:pemBodyLen(region)]
	}
	text := rePGPCRC.ReplaceAllString(rePEMHeaderLine.ReplaceAllString(pemUnescape.Replace(region), ""), "")
	if strings.Contains(text, "...") || strings.Contains(text, "…") {
		return "", start, false, true
	}
	body := 0
	for _, r := range reBodyRun.FindAllString(text, -1) {
		body += len(r)
	}
	if body < pemMinBody {
		return "", start, false, true
	}
	if end < 0 {
		return d.text[start : after+len(region)], start, true, true
	}
	return d.text[start : after+end], start, true, true
}

// pemBodyLen returns how much of s, the text after a BEGIN marker that no
// END marker closes, is that block: blank and armor header lines, then
// consecutive base64 lines. A line ends at a newline or at a \n or \r string
// escape, and may carry string quotes and separators at its ends.
func pemBodyLen(s string) int {
	end, inBody := 0, false
	for i := 0; i < len(s); {
		j, next := pemLineEnd(s, i)
		raw := s[i:j]
		core := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(raw), `"'`))
		core = strings.TrimRight(core, "\"',;)}] \t")
		switch {
		case core != "" && allB64Pad(core):
			inBody = true
			end = i + strings.Index(raw, core) + len(core)
		case !inBody && (core == "" || rePEMHeaderLine.MatchString(raw)):
			// before the body: blank or header line
		default:
			return end
		}
		i = next
	}
	return end
}

// pemLineEnd returns the end of the line starting at i and the start of the
// next one: a newline, or a \n, \r or \r\n string escape, ends a line.
func pemLineEnd(s string, i int) (int, int) {
	for k := i; k < len(s); k++ {
		switch {
		case s[k] == '\n':
			return k, k + 1
		case s[k] == '\\' && k+1 < len(s) && (s[k+1] == 'n' || s[k+1] == 'r'):
			if strings.HasPrefix(s[k:], `\r\n`) {
				return k, k + 4
			}
			return k, k + 2
		}
	}
	return len(s), len(s)
}

func allB64Pad(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isB64(s[i]) && s[i] != '=' {
			return false
		}
	}
	return true
}

// ---- sibling files ----

var (
	reScript     = regexp.MustCompile(`(?i)\.(sh|bash|ps1|bat|cmd|py|mk)$|^Makefile$`)
	reOpenSSLGen = regexp.MustCompile(`\bopenssl\b.*(?:\b(?:genrsa|genpkey)\b|\breq\b.*\s-(?:new|newkey|x509)\b|\becparam\b.*\s-genkey\b)`)
	reSSHKeygen  = regexp.MustCompile(`\bssh-keygen\b`)
	// reSSHKeygenRead: ssh-keygen modes that use an existing key (print the
	// public key, fingerprint, change the passphrase, export, ...). -C
	// (comment) and -P (old passphrase) also appear when generating.
	// reShellSep ends a command (a lone & is left out: 2>&1).
	reShellSep      = regexp.MustCompile("&&|\\|\\||[;|`)]|\\s#")
	reShellWord     = regexp.MustCompile(`"[^"]*"|'[^']*'|\$\([^()]*\)`)
	reSSHKeygenRead = regexp.MustCompile(`(?:^|\s)-[ylpeciBLDRFkQY]\w*(?:\s|$)`)
	lineContinued   = strings.NewReplacer("\\\r\n", " ", "\\\n", " ", "`\r\n", " ", "`\n", " ")
)

// keygen reports a sibling script with one line that generates this file:
// openssl genrsa/genpkey/req -new|-newkey|-x509/ecparam -genkey writing it
// with -keyout/-out, or ssh-keygen -f.
func keygen(in Input) bool {
	if in.Sibling == nil || in.File == "" {
		return false
	}
	base := regexp.QuoteMeta(path.Base(in.File))
	reOut := regexp.MustCompile(`(?:-keyout|-out)\s+["']?(?:\./)?` + base + `(?:["'\s;]|$)`)
	reF := regexp.MustCompile(`-f\s+["']?(?:\./)?` + base + `(?:["'\s;]|$)`)
	for _, n := range in.SiblingNames {
		if !reScript.MatchString(n) {
			continue
		}
		b, ok := in.Sibling(n)
		if !ok || len(b) > scriptMax {
			continue
		}
		for _, l := range strings.Split(lineContinued.Replace(string(b)), "\n") {
			if reOpenSSLGen.MatchString(l) && reOut.MatchString(l) {
				return true
			}
			// Each ssh-keygen command on its own, up to the next shell
			// separator: flags of a chained command are not its flags.
			for _, loc := range reSSHKeygen.FindAllStringIndex(l, -1) {
				args := l[loc[1]:]
				// Inside a quoted string (sh -c "ssh-keygen ...", ssh host
				// '...'), the closing quote ends the command.
				if pre := reShellWord.ReplaceAllString(l[:loc[0]], ""); strings.ContainsAny(pre, `"'`) {
					if e := closingQuote(args, pre[strings.IndexAny(pre, `"'`)]); e >= 0 {
						args = args[:e]
					}
				}
				// Quoted arguments and $(...) are one word: mask them (same
				// length) so a separator inside them does not end the command.
				masked := reShellWord.ReplaceAllStringFunc(args, func(w string) string { return strings.Repeat("x", len(w)) })
				if k := reShellSep.FindStringIndex(masked); k != nil {
					args = args[:k[0]]
				}
				if reF.MatchString(args) && !reSSHKeygenRead.MatchString(args) {
					return true
				}
			}
		}
	}
	return false
}

// closingQuote is the index of the first q in s that ends a quoted string:
// inside double quotes a backslash escapes the next byte (-C \"ci\").
func closingQuote(s string, q byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && q == '"' {
			i++
		} else if s[i] == q {
			return i
		}
	}
	return -1
}

// certNames reads a same-stem sibling certificate (.crt, .pem, .cer; PEM or
// DER) and returns its subject CN and DNS SANs.
func certNames(in Input) []string {
	if in.Sibling == nil || in.File == "" {
		return nil
	}
	base := path.Base(in.File)
	stem := strings.TrimSuffix(base, path.Ext(base))
	have := map[string]bool{}
	for _, n := range in.SiblingNames {
		have[n] = true
	}
	var out []string
	seen := map[string]bool{}
	add := func(c *x509.Certificate) {
		for _, n := range append([]string{c.Subject.CommonName}, c.DNSNames...) {
			if n != "" && !seen[n] && len(out) < maxCertNames {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	for _, ext := range []string{".crt", ".pem", ".cer"} {
		if !have[stem+ext] {
			continue
		}
		b, ok := in.Sibling(stem + ext)
		if !ok {
			continue
		}
		found := false
		for rest := b; ; {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			found = true
			if blk.Type != "CERTIFICATE" {
				continue
			}
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
				add(c)
			}
		}
		if !found {
			if c, err := x509.ParseCertificate(b); err == nil {
				add(c)
			}
		}
	}
	return out
}

// reVersionedDir: a third-party directory named for its release, e.g.
// openssl-1.1.1w, lib-v2.3, name-git-abc1234.
var reVersionedDir = regexp.MustCompile(`(?i)^[a-z][a-z0-9_.+]*(-[a-z][a-z0-9_.+]*)*-(v?\d+(\.\d+)+[a-z0-9.+-]*|git-[0-9a-f]{7,40})$`)

// vendorDir reports a versioned directory on the path that holds a license.
func vendorDir(file string, hasLicense func(string) bool) bool {
	if hasLicense == nil {
		return false
	}
	parts := strings.Split(file, "/")
	for i := 0; i < len(parts)-1; i++ {
		if reVersionedDir.MatchString(parts[i]) && hasLicense(strings.Join(parts[:i+1], "/")) {
			return true
		}
	}
	return false
}
