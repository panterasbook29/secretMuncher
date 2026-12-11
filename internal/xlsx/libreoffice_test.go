package xlsx

import (
	"bytes"
	"context"
	"encoding/csv"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestLibreOffice converts every sheet to CSV with LibreOffice headless and
// checks that each cell arrives as written: hostile text stays text and is
// never computed, numbers stay numbers. It skips when soffice is missing.
func TestLibreOffice(t *testing.T) {
	soffice, err := exec.LookPath("soffice")
	if err != nil {
		t.Skip("soffice not on PATH")
	}
	dir := t.TempDir()
	if keep := os.Getenv("XLSX_OUT"); keep != "" {
		dir = keep
	}
	wb := sample()
	p := filepath.Join(dir, "sample.xlsx")
	if err := os.WriteFile(p, build(t, wb), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	// Filter options: comma, double quote, UTF-8, first line 1, no column
	// formats, default language, quote all text, detect numbers, save as
	// shown, export formulas off, no BOM, sheet -1 = each sheet to a file.
	cmd := exec.CommandContext(ctx, soffice, "--headless", "--norestore",
		"-env:UserInstallation=file://"+filepath.Join(dir, "profile"), "--convert-to",
		"csv:Text - txt - csv (StarCalc):44,34,76,1,,0,true,true,true,false,false,-1", "--outdir", dir, p)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("soffice: %v: %s", err, out)
	}
	csvs, _ := filepath.Glob(filepath.Join(dir, "sample-*.csv"))
	if len(csvs) != len(wb.Sheets) {
		t.Fatalf("want %d sheet CSVs, got %v (%s)", len(wb.Sheets), csvs, out)
	}
	names := []string{"People", "Accounts", "Repositories", "Secrets", "Coverage", "Bad_Name__x___"}
	for i, s := range wb.Sheets {
		raw, err := os.ReadFile(filepath.Join(dir, "sample-"+names[i]+".csv"))
		if err != nil {
			t.Fatal(err)
		}
		compareCSV(t, names[i], s, raw)
	}
	// HTML export shows which cells LibreOffice treats as hyperlinks.
	cmd = exec.CommandContext(ctx, soffice, "--headless", "--norestore",
		"-env:UserInstallation=file://"+filepath.Join(dir, "profile"), "--convert-to", "html", "--outdir", dir, p)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("soffice html: %v: %s", err, out)
	}
	html, err := os.ReadFile(filepath.Join(dir, "sample.html"))
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(html, []byte(`<a href="https://`)); n != len(hostile)+2 || bytes.Contains(html, []byte("javascript")) {
		t.Errorf("LibreOffice sees %d https links (want %d) or a javascript: link", n, len(hostile)+2)
	}
	// Quoted fields in the CSV are text cells. A formula or a number
	// would be written bare.
	raw, _ := os.ReadFile(filepath.Join(dir, "sample-Secrets.csv"))
	for _, h := range []string{"=1+1", "+1", "-1", "@SUM(1)", "=cmd|' /C calc'!A0", "+SUM(1,2)"} {
		if !bytes.Contains(raw, []byte(`,"`+h+`",`)) {
			t.Errorf("%q is not a quoted text field", h)
		}
	}
}

// compareCSV checks one LibreOffice CSV against the sheet it came from.
func compareCSV(t *testing.T, name string, s *Sheet, raw []byte) {
	t.Helper()
	r := csv.NewReader(bytes.NewReader(raw))
	r.FieldsPerRecord = -1
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	want := [][]string{s.Header}
	for _, row := range s.Rows {
		var w []string
		for _, c := range row {
			w = append(w, shown(c))
		}
		want = append(want, w)
	}
	if len(recs) != len(want) {
		t.Fatalf("%s: %d records, want %d", name, len(recs), len(want))
	}
	for i := range want {
		for j, w := range want[i] {
			got := ""
			if j < len(recs[i]) {
				got = recs[i][j]
			}
			// LibreOffice writes CR LF inside a cell as LF.
			if strings.ReplaceAll(got, "\r", "") != strings.ReplaceAll(w, "\r", "") {
				t.Errorf("%s %s%d: LibreOffice read %.60q, want %.60q", name, colName(j), i+1, got, w)
			}
		}
	}
}

// shown is the text a spreadsheet displays for a cell written by this
// package.
func shown(c Cell) string {
	if c.IsNum {
		return strconv.FormatFloat(c.Num, 'f', -1, 64)
	}
	text := c.Text
	if text == "" && c.Link != "" {
		target, ok := linkTarget(c.Link)
		text = shownLink(c.Link, target, ok)
	}
	t, _ := Clean(text)
	return t
}
