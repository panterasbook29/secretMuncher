package xlsx

import (
	"bytes"
	"encoding/xml"
	"strings"
	"testing"
)

// uriChars are the bytes RFC 3986 allows in a URI.
const uriChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&'()*+,;=%"

// FuzzCell writes arbitrary text as a sheet name, a header, a text cell and
// a link cell. Property: every part is well-formed XML, the cells parse
// back to the cleaned text, no cell is a formula, the sheet name obeys
// Excel's rules, and every stored link is an http(s) URL.
func FuzzCell(f *testing.F) {
	for _, h := range hostile {
		f.Add(h, "https://example.com/x")
	}
	f.Add("]]>", "javascript:alert(1)")
	f.Add("x", "https://example.com/a\nb")
	f.Add("'History'", `\\host\share`)
	f.Add("q", "https://example.com/p?q=\"<>%zz#frag")
	f.Add(strings.Repeat("\U0001F511", 17000), "http://example.com/\"<&>")
	f.Fuzz(func(t *testing.T, text, link string) {
		var w Workbook
		s := w.Add(text, text)
		s.Row(T(text), L(text, link))
		files := parts(t, build(t, &w))
		if bytes.Contains(files["xl/worksheets/sheet1.xml"], []byte("<f")) {
			t.Fatal("formula element in sheet")
		}
		sh := sheetOf(t, files, "1")
		want, _ := Clean(text)
		for _, ref := range []string{"A1", "A2"} {
			c := cellAt(sh, ref)
			if want == "" {
				if c.R != "" && ref == "A2" {
					t.Fatalf("%s: empty text written as %+v", ref, c)
				}
				continue
			}
			if c.T != "inlineStr" || c.Is.T != want {
				t.Fatalf("%s: read back %+v, want %q", ref, c, want)
			}
		}
		target, ok := linkTarget(link)
		b := cellAt(sh, "B2")
		shownText := want
		if text == "" && link != "" {
			shownText, _ = Clean(shownLink(link, target, ok))
		}
		if shownText != "" && b.Is.T != shownText {
			t.Fatalf("B2: read back %q, want %q", b.Is.T, shownText)
		}
		var rels xRels
		if raw, has := files["xl/worksheets/_rels/sheet1.xml.rels"]; has != ok {
			t.Fatalf("link %q: rels present %v, accepted %v", link, has, ok)
		} else if has {
			if err := xml.Unmarshal(raw, &rels); err != nil {
				t.Fatal(err)
			}
			got := rels.Rels[0].Target
			if got != target || !(strings.HasPrefix(got, "https://") || strings.HasPrefix(got, "http://")) ||
				strings.IndexFunc(got, func(r rune) bool { return !strings.ContainsRune(uriChars, r) }) >= 0 {
				t.Fatalf("link %q stored as %q", link, got)
			}
		}
		var wb struct {
			Sheets []struct {
				Name string `xml:"name,attr"`
			} `xml:"sheets>sheet"`
		}
		if err := xml.Unmarshal(files["xl/workbook.xml"], &wb); err != nil {
			t.Fatal(err)
		}
		n := wb.Sheets[0].Name
		if n == "" || utf16Len(n) > maxSheetName || strings.ContainsAny(n, "[]:*?/\\\x00\t\n\r") ||
			strings.HasPrefix(n, "'") || strings.HasSuffix(n, "'") || strings.EqualFold(n, "history") {
			t.Fatalf("sheet name %q from %q", n, text)
		}
	})
}
