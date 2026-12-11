package xlsx

import (
	"fmt"
	"io"
	"strings"
)

// escapeTo writes s as XML character data that is also safe inside a
// double- or single-quoted attribute. Tab, LF and CR become character
// references so that neither text nor attribute normalization changes them.
// s must already hold only XML characters (see Clean).
func escapeTo(w io.StringWriter, s string) {
	last := 0
	for i := 0; i < len(s); i++ {
		var rep string
		switch s[i] {
		case '&':
			rep = "&amp;"
		case '<':
			rep = "&lt;"
		case '>':
			rep = "&gt;"
		case '"':
			rep = "&quot;"
		case '\'':
			rep = "&apos;"
		case '\t':
			rep = "&#x9;"
		case '\n':
			rep = "&#xA;"
		case '\r':
			rep = "&#xD;"
		default:
			continue
		}
		w.WriteString(s[last:i])
		w.WriteString(rep)
		last = i + 1
	}
	w.WriteString(s[last:])
}

func escape(s string) string {
	var b strings.Builder
	escapeTo(&b, s)
	return b.String()
}

type part struct{ name, body string }

// workbookParts returns the parts that describe the sheets, in a fixed
// order. They follow the sheets in the zip because the filter ranges need
// each sheet's row count.
func workbookParts(sheets []sheetInfo) []part {
	var ct, names, rels, defined strings.Builder
	for i, s := range sheets {
		n := i + 1
		fmt.Fprintf(&ct, `<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`, n)
		fmt.Fprintf(&names, `<sheet name="%s" sheetId="%d" r:id="rId%d"/>`, escape(s.name), n, n)
		fmt.Fprintf(&rels, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>`, n, n)
		if s.ncols > 0 {
			// The hidden name Excel pairs with an autofilter. A quote in a
			// sheet name is doubled inside the quoted reference.
			ref := "'" + strings.ReplaceAll(s.name, "'", "''") + "'!$A$1:$" + colName(s.ncols-1) + "$" + fmt.Sprint(s.rows+1)
			fmt.Fprintf(&defined, `<definedName name="_xlnm._FilterDatabase" localSheetId="%d" hidden="1">%s</definedName>`, i, escape(ref))
		}
	}
	fmt.Fprintf(&rels, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`, len(sheets)+1)
	return []part{
		{"[Content_Types].xml", `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
			`<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>` +
			ct.String() + `</Types>`},
		{"_rels/.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`},
		{"xl/workbook.xml", `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
			`<bookViews><workbookView/></bookViews>` +
			`<sheets>` + names.String() + `</sheets>` + wrapNonEmpty("definedNames", defined.String()) + `</workbook>`},
		{"xl/_rels/workbook.xml.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` + rels.String() + `</Relationships>`},
		{"xl/styles.xml", stylesXML},
	}
}

func wrapNonEmpty(tag, inner string) string {
	if inner == "" {
		return ""
	}
	return "<" + tag + ">" + inner + "</" + tag + ">"
}

// stylesXML defines the cellXfs the style constants index: default, header
// (bold, filled, bottom border), quotePrefix text, link, link with
// quotePrefix.
const stylesXML = `<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
	`<fonts count="3"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font>` +
	`<font><u/><sz val="11"/><color rgb="FF0563C1"/><name val="Calibri"/></font></fonts>` +
	`<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>` +
	`<fill><patternFill patternType="solid"><fgColor rgb="FFD9E1F2"/><bgColor indexed="64"/></patternFill></fill></fills>` +
	`<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>` +
	`<border><left/><right/><top/><bottom style="thin"><color auto="1"/></bottom><diagonal/></border></borders>` +
	`<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>` +
	`<cellXfs count="5">` +
	`<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>` +
	`<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"/>` +
	`<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" quotePrefix="1"/>` +
	`<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/>` +
	`<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1" quotePrefix="1"/>` +
	`</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`

// Sheet is an in-memory sheet for Workbook: a header row and data rows.
type Sheet struct {
	Name   string
	Header []string
	Widths []float64 // characters per column; 0 sizes the column from its content
	Rows   [][]Cell
}

// Row appends a data row. The cells are copied, as SheetWriter.Row does, so
// a caller may reuse its slice.
func (s *Sheet) Row(cells ...Cell) { s.Rows = append(s.Rows, append([]Cell(nil), cells...)) }

// Workbook is an in-memory list of sheets. Write streams it through a
// Writer, so the rows are held once, never also as rendered XML. Use Writer
// directly when the rows need not be held at all.
type Workbook struct{ Sheets []*Sheet }

// Add appends a sheet and returns it.
func (w *Workbook) Add(name string, header ...string) *Sheet {
	s := &Sheet{Name: name, Header: header}
	w.Sheets = append(w.Sheets, s)
	return s
}

// Write encodes the workbook to out.
func (w *Workbook) Write(out io.Writer) error {
	xw := NewWriter(out)
	for _, s := range w.Sheets {
		sw, err := xw.NewSheet(s.Name, s.Header, s.Widths)
		if err != nil {
			return err
		}
		for _, r := range s.Rows {
			if err := sw.Row(r...); err != nil {
				return fmt.Errorf("xlsx: sheet %q: %w", sw.Name(), err)
			}
		}
	}
	return xw.Close()
}
