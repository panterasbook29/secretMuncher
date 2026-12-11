package report

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/run"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
	"github.com/panterasbook29/secretMuncher/internal/xlsx"
)

// numericCols are the findings.csv columns the Secrets sheet writes as
// number cells: secret_id, score and line.
var numericCols = map[int]bool{0: true, 2: true, 11: true}

// urlCol is the url column of findings.csv.
const urlCol = 20

// xlsxRun is a fresh run directory with an open, empty run database.
func xlsxRun(t *testing.T) (run.Dir, *store.Store) {
	t.Helper()
	d, err := run.Create(filepath.Join(t.TempDir(), "run"), run.Config{Company: "Example Corp", Domains: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(d.DB())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return d, st
}

func upsert(t *testing.T, st *store.Store, kind, platform, key, label string, data map[string]any) int64 {
	t.Helper()
	id, _, err := st.UpsertEntity(kind, platform, key, label, data, 0)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// hostileRaw are the raw secret values of the fixture. None may reach the
// workbook.
var hostileRaw []string

// fillHostile builds a run with every sheet populated and with text from
// scanned repositories that a spreadsheet could take for a formula.
func fillHostile(t *testing.T, d run.Dir, st *store.Store) {
	t.Helper()
	gh := upsert(t, st, collectors.KRepo, "github", "example/widgets", "Example/Widgets",
		map[string]any{"scope": collectors.ScopeCompany, "mirror": "full", "size_kb": 120.0, "pushed_at": "2024-05-01T00:00:00Z"})
	npm := upsert(t, st, collectors.KRepo, "npm", "demo-widget", "demo-widget", map[string]any{"scope": collectors.ScopeCompany, "artifact": "npm",
		"mirror": "full", "versions_built": 2.0, "versions_total": 7.0, "commits": map[string]any{testSHA: map[string]any{"v": "1.1.0"}}})
	upsert(t, st, collectors.KRepo, "github", "someone/notes", "someone/notes",
		map[string]any{"scope": collectors.ScopeMention, "domain_hits": 3.0})
	upsert(t, st, collectors.KOrg, "github", "example", "Example", map[string]any{"seed": true})
	acct := upsert(t, st, collectors.KAccount, "github", "jroe", "JRoe", map[string]any{"gh_id": "42"})
	upsert(t, st, collectors.KAccount, "github", "oldname", "OldName", map[string]any{"gh_id": "42", "exists": "false"})
	person := upsert(t, st, "person", "", "=jane roe", "=Jane Roe", map[string]any{"title": "+Staff Engineer", "role_class": "engineering"})
	must(t, st.AddEdge(person, acct, "same_as"))
	must(t, st.AddMatch(store.Match{PersonID: person, AccountID: acct, Collector: "test", Feature: "commit_email_matches_work_email", Value: "x", Points: 8}))

	ctxFile := filepath.Join(d.Path, "findings", "ctx-1.txt")
	add := func(repo int64, secret, file, author, email string, line int, commit string) {
		hostileRaw = append(hostileRaw, secret)
		f := store.Finding{RepoID: repo, Scanner: "gitleaks", Rule: "generic-api-key", SecretHash: scan.Hash(secret), Secret: secret, File: file,
			Commit: commit, Author: author, Email: email, Date: "2024-01-02T03:04:05Z", Line: line, OnBranch: 1, InHead: 1, Context: ctxFile}
		if _, err := st.AddFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	add(gh, "-----BEGIN PRIVATE KEY-----synthetic-not-a-key-0001", "=cmd|' /C calc'!A0.txt", "+SUM(1,2)", "@dev@example.com", 3, testSHA)
	add(gh, "synthetic-token-value-0002-abcdefgh", "dir with space/#frag.env", "-2+3", "dev@example.com", 7, testSHA2)
	add(gh, "synthetic-token-value-0003-abcdefgh", "ctl\x01char.env", "\tTabbed Author", "x@unrelated.test", 0, testSHA)
	add(npm, "synthetic-token-value-0004-abcdefgh", "package/dist/app.min.js", "=HYPERLINK(\"https://evil.test\",\"x\")", "pub@example.com", 12, testSHA)
	// The same value twice: one secret, two locations.
	add(npm, "synthetic-token-value-0002-abcdefgh", "package/lib/b.js", "Pub", "pub@example.com", 2, testSHA)

	must(t, st.StartJob("crtsh", gh))
	must(t, st.FinishJob("crtsh", gh, "done", ""))
	must(t, st.AddGap("gitlab", "=subject", "+reason with <xml> & \"quotes\""))
	must(t, st.AddGap("bitbucket", "b", "over budget"))
}

func buildWrite(t *testing.T, d run.Dir, st *store.Store, o WriteOptions) Written {
	t.Helper()
	rep, err := Build(d, st)
	if err != nil {
		t.Fatal(err)
	}
	w, err := Write(d, rep, o)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// wbCell is one cell as stored in the sheet XML.
type wbCell struct {
	text  string
	num   bool
	style string
	link  string
}

type wbSheet struct {
	name string
	rows [][]wbCell
}

type xmlSheet struct {
	Rows []struct {
		Cells []struct {
			R  string    `xml:"r,attr"`
			T  string    `xml:"t,attr"`
			S  string    `xml:"s,attr"`
			V  string    `xml:"v"`
			F  *struct{} `xml:"f"`
			Is struct {
				T string `xml:"t"`
			} `xml:"is"`
		} `xml:"c"`
	} `xml:"sheetData>row"`
	Links []struct {
		Ref string `xml:"ref,attr"`
		ID  string `xml:"http://schemas.openxmlformats.org/officeDocument/2006/relationships id,attr"`
	} `xml:"hyperlinks>hyperlink"`
}

type xmlRels struct {
	Rels []struct {
		ID     string `xml:"Id,attr"`
		Target string `xml:"Target,attr"`
	} `xml:"Relationship"`
}

type xmlWorkbook struct {
	Sheets []struct {
		Name string `xml:"name,attr"`
	} `xml:"sheets>sheet"`
}

// zipParts returns every part of the workbook, decompressed, after checking
// that each is well-formed XML.
func zipParts(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		dec := xml.NewDecoder(bytes.NewReader(body))
		for {
			if _, err := dec.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("%s is not well-formed XML: %v", f.Name, err)
			}
		}
		out[f.Name] = body
	}
	return out
}

// colIndex turns the letters of a cell reference into a column index.
func colIndex(ref string) int {
	n := 0
	for _, c := range ref {
		if c < 'A' || c > 'Z' {
			break
		}
		n = n*26 + int(c-'A'+1)
	}
	return n - 1
}

func rowIndex(ref string) int {
	i := strings.IndexFunc(ref, func(r rune) bool { return r >= '0' && r <= '9' })
	n, _ := strconv.Atoi(ref[i:])
	return n - 1
}

// readWorkbook parses every sheet back into dense rows.
func readWorkbook(t *testing.T, path string) ([]wbSheet, map[string][]byte) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return parseWorkbook(t, b)
}

func parseWorkbook(t *testing.T, b []byte) ([]wbSheet, map[string][]byte) {
	t.Helper()
	parts := zipParts(t, b)
	var wb xmlWorkbook
	must(t, xml.Unmarshal(parts["xl/workbook.xml"], &wb))
	var out []wbSheet
	for i, s := range wb.Sheets {
		var sx xmlSheet
		must(t, xml.Unmarshal(parts[fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1)], &sx))
		targets := map[string]string{}
		if rb, ok := parts[fmt.Sprintf("xl/worksheets/_rels/sheet%d.xml.rels", i+1)]; ok {
			var rels xmlRels
			must(t, xml.Unmarshal(rb, &rels))
			for _, r := range rels.Rels {
				targets[r.ID] = r.Target
			}
		}
		links := map[string]string{}
		for _, l := range sx.Links {
			links[l.Ref] = targets[l.ID]
		}
		sh := wbSheet{name: s.Name}
		for _, r := range sx.Rows {
			for _, c := range r.Cells {
				if c.F != nil {
					t.Fatalf("%s %s: formula element", s.Name, c.R)
				}
				ri, ci := rowIndex(c.R), colIndex(c.R)
				for len(sh.rows) <= ri {
					sh.rows = append(sh.rows, nil)
				}
				for len(sh.rows[ri]) <= ci {
					sh.rows[ri] = append(sh.rows[ri], wbCell{})
				}
				cell := wbCell{style: c.S, link: links[c.R]}
				switch c.T {
				case "inlineStr":
					cell.text = c.Is.T
				case "":
					cell.text, cell.num = c.V, true
				default:
					t.Fatalf("%s %s: cell type %q, want inlineStr or a number", s.Name, c.R, c.T)
				}
				sh.rows[ri][ci] = cell
			}
		}
		out = append(out, sh)
	}
	return out, parts
}

// at is cell i of a row, empty when the writer left it out.
func at(row []wbCell, i int) wbCell {
	if i < len(row) {
		return row[i]
	}
	return wbCell{}
}

func sheetNamed(t *testing.T, sheets []wbSheet, name string) wbSheet {
	t.Helper()
	for _, s := range sheets {
		if s.name == name {
			return s
		}
	}
	t.Fatalf("no sheet %s", name)
	return wbSheet{}
}

func readCSV(t *testing.T, path string) [][]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

// unprefix undoes the CSV's formula guard (cell): the workbook stores the
// text unchanged and marks it with quotePrefix instead.
func unprefix(v string) string {
	if len(v) > 1 && v[0] == '\'' && strings.ContainsAny(v[1:2], "=+-@\t\r") {
		return v[1:]
	}
	return v
}

func formulaStart(v string) bool {
	v = strings.TrimLeft(v, " \t\r\n")
	return v != "" && strings.ContainsAny(v[:1], "=+-@")
}

// compareSecrets checks the Secrets sheet against findings.csv cell by cell.
func compareSecrets(t *testing.T, sh wbSheet, recs [][]string) {
	t.Helper()
	if len(sh.rows) != len(recs) {
		t.Fatalf("Secrets has %d rows, findings.csv %d records", len(sh.rows), len(recs))
	}
	for i, rec := range recs {
		row := sh.rows[i]
		if len(row) > len(rec) {
			t.Errorf("row %d: %d cells, CSV has %d", i+1, len(row), len(rec))
		}
		for j, v := range rec {
			want, _ := xlsx.Clean(unprefix(v))
			var got wbCell
			if j < len(row) {
				got = row[j]
			}
			if i > 0 && numericCols[j] {
				wf, err1 := strconv.ParseFloat(want, 64)
				gf, err2 := strconv.ParseFloat(got.text, 64)
				if !got.num || err1 != nil || err2 != nil || wf != gf {
					t.Errorf("row %d col %s: got %q (number %v), want the number %q", i+1, secretsHeader[j], got.text, got.num, want)
				}
				continue
			}
			if got.num || got.text != want {
				t.Errorf("row %d col %s: got %q, want %q", i+1, recs[0][j], got.text, want)
			}
			if formulaStart(got.text) && got.style != "2" && got.style != "4" && got.style != "1" {
				t.Errorf("row %d col %s: %q has style %q, want quotePrefix", i+1, recs[0][j], got.text, got.style)
			}
			if i > 0 && j == urlCol && got.text != "" && got.link == "" {
				t.Errorf("row %d: url %q is not a hyperlink", i+1, got.text)
			}
		}
	}
}

func TestXLSXSecretsMatchCSV(t *testing.T) {
	d, st := xlsxRun(t)
	hostileRaw = nil
	fillHostile(t, d, st)
	w := buildWrite(t, d, st, WriteOptions{})
	if w.XLSXErr != nil || w.XLSX != filepath.Join(d.Path, XLSXName) {
		t.Fatalf("workbook: %q, %v", w.XLSX, w.XLSXErr)
	}
	sheets, parts := readWorkbook(t, w.XLSX)
	var names []string
	for _, s := range sheets {
		names = append(names, s.name)
	}
	if want := []string{SheetSummary, SheetSecrets, SheetPeople, SheetAccounts, SheetRepos, SheetCoverage}; !slices.Equal(names, want) {
		t.Fatalf("sheets %v, want %v", names, want)
	}
	recs := readCSV(t, w.CSV)
	if !slices.Equal(recs[0], secretsHeader) {
		t.Fatalf("findings.csv header %v differs from the Secrets header %v", recs[0], secretsHeader)
	}
	if len(recs) != 6 {
		t.Fatalf("findings.csv has %d records, want a header and 5 locations", len(recs))
	}
	compareSecrets(t, sheetNamed(t, sheets, SheetSecrets), recs)

	t.Run("no raw secret", func(t *testing.T) {
		for name, body := range parts {
			for _, raw := range hostileRaw {
				if bytes.Contains(body, []byte(raw)) {
					t.Errorf("%s holds the raw value %s", name, scan.Redact(raw))
				}
			}
		}
	})
	t.Run("context relative", func(t *testing.T) {
		for _, r := range sheetNamed(t, sheets, SheetSecrets).rows[1:] {
			if got := r[len(r)-1].text; got != filepath.Join("findings", "ctx-1.txt") {
				t.Errorf("context %q, want the path relative to the run", got)
			}
		}
	})
	t.Run("people", func(t *testing.T) {
		p := sheetNamed(t, sheets, SheetPeople)
		if len(p.rows) != 2 || p.rows[1][0].text != "=Jane Roe" || p.rows[1][0].style != "2" || p.rows[1][1].text != "+Staff Engineer" {
			t.Fatalf("people rows %+v", p.rows)
		}
		if got := p.rows[1][6].text; got != "github:jroe" {
			t.Errorf("accounts %q, want github:jroe without Markdown bold", got)
		}
	})
	t.Run("accounts", func(t *testing.T) {
		a := sheetNamed(t, sheets, SheetAccounts)
		if len(a.rows) != 3 {
			t.Fatalf("accounts rows %d, want header and 2", len(a.rows))
		}
		live, gone := a.rows[1], a.rows[2]
		if live[1].text != "JRoe" || live[2].link != "https://github.com/JRoe" || live[5].text != "=Jane Roe" || live[6].text != "same_as" || live[8].text != "true" {
			t.Errorf("live account row %+v", live)
		}
		if gone[1].text != "OldName" || gone[8].text != "false" || gone[9].text != "github:JRoe" {
			t.Errorf("deleted account row %+v", gone)
		}
	})
	t.Run("repos", func(t *testing.T) {
		r := sheetNamed(t, sheets, SheetRepos)
		if len(r.rows) != 4 {
			t.Fatalf("repo rows %d, want header and 3", len(r.rows))
		}
		byName := map[string][]wbCell{}
		for _, row := range r.rows[1:] {
			byName[row[0].text+":"+row[1].text] = row
		}
		gh := byName["github:Example/Widgets"]
		found := func(row []wbCell) string { return at(row, 14).text + "+" + at(row, 15).text }
		if gh == nil || gh[2].link != "https://github.com/Example/Widgets" || !gh[10].num || gh[10].text != "120" || found(gh) != "1+2" {
			t.Errorf("github repo row %+v", gh)
		}
		npm := byName["npm:demo-widget"]
		if npm == nil || npm[4].text != "npm" || npm[11].text != "2" || npm[12].text != "7" || found(npm) != "0+2" {
			t.Errorf("npm repo row %+v", npm)
		}
		if m := byName["github:someone/notes"]; m == nil || m[3].text != collectors.ScopeMention || at(m, 17).text != "3" || found(m) != "0+0" {
			t.Errorf("mention repo row %+v", m)
		}
	})
	t.Run("coverage", func(t *testing.T) {
		c := sheetNamed(t, sheets, SheetCoverage)
		var got []string
		for _, row := range c.rows[1:] {
			got = append(got, row[0].text+" "+row[1].text)
		}
		if want := []string{"job crtsh", "gap bitbucket", "gap gitlab"}; !slices.Equal(got, want) {
			t.Errorf("coverage rows %v, want %v", got, want)
		}
		if g := c.rows[3]; g[6].text != "=subject" || g[6].style != "2" || g[7].text != "+reason with <xml> & \"quotes\"" {
			t.Errorf("gap row %+v", g)
		}
	})
	t.Run("summary", func(t *testing.T) {
		sum := map[string]wbCell{}
		for _, row := range sheetNamed(t, sheets, SheetSummary).rows[1:] {
			sum[row[0].text+"/"+row[1].text] = at(row, 2)
		}
		if c := sum["secrets/total (unique)"]; !c.num || c.text != "4" {
			t.Errorf("unique secrets %+v, want 4", c)
		}
		if c := sum["secrets/total (locations)"]; c.text != "5" {
			t.Errorf("locations %+v, want 5", c)
		}
		if c := sum["coverage/gaps"]; c.text != "2" {
			t.Errorf("gaps %+v, want 2", c)
		}
	})
}

// TestXLSXManySecrets: 500 secrets give 500 rows, equal to the CSV, and the
// same report gives the same bytes.
func TestXLSXManySecrets(t *testing.T) {
	d, st := xlsxRun(t)
	repo := upsert(t, st, collectors.KRepo, "github", "example/widgets", "example/widgets", map[string]any{"scope": collectors.ScopeCompany, "mirror": "full"})
	for i := range 500 {
		secret := fmt.Sprintf("synthetic-many-value-%04d-abcdefgh", i)
		f := store.Finding{RepoID: repo, Scanner: "gitleaks", Rule: "generic-api-key", SecretHash: scan.Hash(secret), Secret: secret,
			File: fmt.Sprintf("conf/%03d.env", i), Commit: testSHA, Email: "dev@example.com", Line: i + 1, OnBranch: 1, InHead: 1}
		if _, err := st.AddFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	w := buildWrite(t, d, st, WriteOptions{})
	sheets, _ := readWorkbook(t, w.XLSX)
	recs := readCSV(t, w.CSV)
	if len(recs) != 501 {
		t.Fatalf("CSV records %d, want 501", len(recs))
	}
	compareSecrets(t, sheetNamed(t, sheets, SheetSecrets), recs)
	first, err := os.ReadFile(w.XLSX)
	must(t, err)
	w = buildWrite(t, d, st, WriteOptions{})
	second, err := os.ReadFile(w.XLSX)
	must(t, err)
	if !bytes.Equal(first, second) {
		t.Fatal("the same run gave a different workbook")
	}
}

// TestXLSXEmpty: no secrets and no people still give a valid workbook with
// every sheet and its header.
func TestXLSXEmpty(t *testing.T) {
	d, st := xlsxRun(t)
	w := buildWrite(t, d, st, WriteOptions{})
	sheets, _ := readWorkbook(t, w.XLSX)
	if len(sheets) != 6 {
		t.Fatalf("%d sheets, want 6", len(sheets))
	}
	for _, s := range sheets {
		if len(s.rows) == 0 || s.rows[0][0].text == "" || s.rows[0][0].style != "1" {
			t.Errorf("%s: no header row", s.name)
		}
		if s.name != SheetSummary && len(s.rows) != 1 {
			t.Errorf("%s: %d rows, want only the header", s.name, len(s.rows))
		}
	}
	compareSecrets(t, sheetNamed(t, sheets, SheetSecrets), readCSV(t, w.CSV))
}

func TestWriteNoXLSX(t *testing.T) {
	d, st := xlsxRun(t)
	w := buildWrite(t, d, st, WriteOptions{NoXLSX: true})
	if w.XLSX != "" || w.XLSXErr != nil {
		t.Fatalf("workbook %q, %v with NoXLSX", w.XLSX, w.XLSXErr)
	}
	if _, err := os.Stat(filepath.Join(d.Path, XLSXName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("report.xlsx written with NoXLSX: %v", err)
	}
	for _, p := range []string{w.JSON, w.Markdown, w.CSV} {
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}
}

// TestWriteXLSXFailure: a workbook failure is reported, the other files are
// written, and neither a stale workbook nor a temporary file is left.
func TestWriteXLSXFailure(t *testing.T) {
	d, st := xlsxRun(t)
	stale := filepath.Join(d.Path, XLSXName)
	must(t, os.WriteFile(stale, []byte("old"), 0o600))
	workbookTo = func(io.Writer, *Report, string) error { return errors.New("disk full") }
	t.Cleanup(func() { workbookTo = writeWorkbook })
	w := buildWrite(t, d, st, WriteOptions{})
	if w.XLSXErr == nil || !strings.Contains(w.XLSXErr.Error(), "disk full") || w.XLSX != "" {
		t.Fatalf("XLSXErr %v, XLSX %q", w.XLSXErr, w.XLSX)
	}
	for _, p := range []string{w.JSON, w.Markdown, w.CSV} {
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stale workbook left in place: %v", err)
	}
	tmps, _ := filepath.Glob(filepath.Join(d.Path, ".report-*"))
	if len(tmps) > 0 {
		t.Errorf("temporary files left: %v", tmps)
	}

	// A directory in the workbook's place makes the rename fail too.
	workbookTo = writeWorkbook
	must(t, os.Mkdir(stale, 0o750))
	must(t, os.WriteFile(filepath.Join(stale, "keep"), nil, 0o600))
	w = buildWrite(t, d, st, WriteOptions{})
	if w.XLSXErr == nil || w.CSV == "" {
		t.Fatalf("rename onto a directory: XLSXErr %v", w.XLSXErr)
	}
}

func TestAccountLinks(t *testing.T) {
	rep := &Report{Idents: []Identity{
		{Person: "A", Account: "github:x", Linked: "maybe_same_as"},
		{Person: "B", Account: "github:x", Linked: "same_as"},
		{Person: "C", Account: "github:x", Linked: "maybe_same_as"},
		{Person: "D", Account: "github:y"},
	}}
	got := accountLinks(rep)
	if x := got["github:x"]; x == nil || x.rel != "same_as" || strings.Join(x.people, ",") != "A,B,C" {
		t.Errorf("github:x %+v", x)
	}
	if got["github:y"] != nil {
		t.Error("an unlinked pair is not a link")
	}
}

// TestXLSXLibreOffice converts the workbook with LibreOffice headless and
// checks that its Secrets sheet reads as findings.csv: hostile text stays
// text and is never computed. It skips when soffice is missing.
func TestXLSXLibreOffice(t *testing.T) {
	soffice, err := exec.LookPath("soffice")
	if err != nil {
		t.Skip("soffice not on PATH")
	}
	d, st := xlsxRun(t)
	hostileRaw = nil
	fillHostile(t, d, st)
	w := buildWrite(t, d, st, WriteOptions{})
	out := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	// Filter options as in internal/xlsx: comma, double quote, UTF-8, quote
	// all text, save as shown, no formulas, each sheet to its own file.
	cmd := exec.CommandContext(ctx, soffice, "--headless", "--norestore",
		"-env:UserInstallation=file://"+filepath.Join(out, "profile"), "--convert-to",
		"csv:Text - txt - csv (StarCalc):44,34,76,1,,0,true,true,true,false,false,-1", "--outdir", out, w.XLSX)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("soffice: %v: %s", err, b)
	}
	raw, err := os.ReadFile(filepath.Join(out, "report-"+SheetSecrets+".csv"))
	if err != nil {
		t.Fatal(err)
	}
	r := csv.NewReader(bytes.NewReader(raw))
	r.FieldsPerRecord = -1
	got, err := r.ReadAll()
	must(t, err)
	want := readCSV(t, w.CSV)
	if len(got) != len(want) {
		t.Fatalf("LibreOffice Secrets has %d records, findings.csv %d", len(got), len(want))
	}
	for i := range want {
		for j, v := range want[i] {
			wv, _ := xlsx.Clean(unprefix(v))
			gv := ""
			if j < len(got[i]) {
				gv = got[i][j]
			}
			if i > 0 && numericCols[j] {
				wf, _ := strconv.ParseFloat(wv, 64)
				gf, err := strconv.ParseFloat(gv, 64)
				if err != nil || math.Abs(wf-gf) > 1e-6*math.Max(1, math.Abs(wf)) {
					t.Errorf("row %d col %s: LibreOffice %q, want %q", i+1, want[0][j], gv, wv)
				}
				continue
			}
			if gv != wv {
				t.Errorf("row %d col %s: LibreOffice %q, want %q", i+1, want[0][j], gv, wv)
			}
		}
	}
	for _, h := range []string{"=cmd|' /C calc'!A0.txt", "+SUM(1,2)", "-2+3"} {
		if !bytes.Contains(raw, []byte(`"`+h+`"`)) {
			t.Errorf("%q is not a quoted text field in LibreOffice's CSV", h)
		}
	}
	// Names, titles and gap subjects come from scraped pages and API data:
	// they must stay text on the other sheets too.
	for sheet, hs := range map[string][]string{
		SheetPeople:   {"=Jane Roe", "+Staff Engineer"},
		SheetAccounts: {"=Jane Roe"},
		SheetCoverage: {"=subject", "+reason with <xml> & \"\"quotes\"\""},
	} {
		b, err := os.ReadFile(filepath.Join(out, "report-"+sheet+".csv"))
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hs {
			if !bytes.Contains(b, []byte(`"`+h+`"`)) {
				t.Errorf("%s: %q is not a quoted text field in LibreOffice's CSV", sheet, h)
			}
		}
	}
}

// FuzzXLSXReport renders a report whose text comes from the fuzzer and
// checks that every part is well-formed XML, no cell is a formula, and the
// Secrets cells read back as the cleaned input.
func FuzzXLSXReport(f *testing.F) {
	f.Add("=1+1", "https://example.com/a b#L1", 7.5, 3)
	f.Add("-----BEGIN", "\x00\x01<x>&\"]]>", math.NaN(), -1)
	f.Add("@SUM(1)", "javascript:alert(1)", math.Inf(1), 0)
	f.Fuzz(func(t *testing.T, a, b string, score float64, line int) {
		rep := &Report{
			Secrets: []Secret{{Tier: a, Redacted: b, Hash: a, Locations: []Location{{Repo: a, File: b, Author: a, Email: b, URL: b, Context: a,
				Score: score, Line: line, Reasons: []string{a, b}, Outcome: a, Why: b}}}},
			People: []Person{{Name: a, Title: b, Accounts: []string{"**" + a + "**", b}, Emails: []string{b}}},
			Items: []Item{{Kind: "account", Platform: "github", Key: a, Label: a, Data: map[string]any{"gh_id": b}},
				{Kind: "repo", Platform: "github", Key: b, Label: b, Data: map[string]any{"scope": collectors.ScopeCompany, "size_kb": score, "skip_reason": a}}},
			Idents: []Identity{{Person: b, Account: "github:" + a, Linked: "same_as"}},
			Jobs:   map[string]map[string]int{a: {"done": line}},
			Gaps:   []store.Gap{{Collector: a, Subject: b, Reason: a}},
			Counts: map[string]int{b: line},
		}
		var buf bytes.Buffer
		if err := writeWorkbook(&buf, rep, "/run"); err != nil {
			t.Fatal(err)
		}
		sheets, _ := parseWorkbook(t, buf.Bytes())
		sec := sheetNamed(t, sheets, SheetSecrets)
		if len(sec.rows) != 2 {
			t.Fatalf("Secrets rows %d, want 2", len(sec.rows))
		}
		for j, want := range []string{a, b} {
			col := []int{9, 10}[j] // repo and file
			if w, _ := xlsx.Clean(want); at(sec.rows[1], col).text != w {
				t.Errorf("col %d: %q, want %q", col, at(sec.rows[1], col).text, w)
			}
		}
	})
}
