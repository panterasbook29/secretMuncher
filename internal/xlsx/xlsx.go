// Package xlsx writes a small Office Open XML workbook with the standard
// library only. Every text cell is an inline string and the writer has no
// way to emit a formula, so text from scanned repositories can never run in
// a spreadsheet. Sheets get a bold frozen header row with an autofilter,
// column widths and external http(s) hyperlinks. Output is deterministic:
// the same input gives the same bytes.
//
// Writer streams: rows go to the zip as they arrive, after a short sample
// used to size the columns. Workbook is an in-memory convenience on top.
package xlsx

import (
	"archive/zip"
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"time"
	"unicode/utf8"
)

// Excel's sheet limits.
const (
	MaxRows  = 1048576 // rows per sheet, header included
	MaxCols  = 16384   // columns per sheet
	MaxLinks = 65530   // hyperlinks per sheet; later cells keep the text only
)

// sampleRows is how many data rows size the automatic column widths. Rows
// are held in memory only until the sample is full.
const sampleRows = 200

// Automatic column widths, in characters.
const (
	minWidth = 8
	maxWidth = 60
	// maxCustomWidth is Excel's largest column width.
	maxCustomWidth = 255
)

var (
	// ErrTooManyRows is returned by Row once a sheet holds MaxRows rows.
	ErrTooManyRows = errors.New("xlsx: sheet row limit reached")
	// ErrTooManyCols is returned for a header or row wider than MaxCols.
	ErrTooManyCols = errors.New("xlsx: sheet column limit exceeded")
	// ErrClosed is returned when a finished sheet or writer is used.
	ErrClosed = errors.New("xlsx: writer closed")
)

// Cell is one value: text (the default) or a number.
type Cell struct {
	Text  string
	Num   float64
	IsNum bool
	Link  string // http(s) URL, shown as a hyperlink on a text cell (ignored on a number)
}

// T is a text cell.
func T(s string) Cell { return Cell{Text: s} }

// N is a number cell. NaN and infinities have no number form in a workbook
// and are written as text.
func N(f float64) Cell { return Cell{Num: f, IsNum: true} }

// I is a number cell for an integer. Integers Excel cannot hold exactly
// (beyond 2^53) are written as text so no digit changes.
func I(n int64) Cell {
	if n > 1<<53 || n < -(1<<53) {
		return T(strconv.FormatInt(n, 10))
	}
	return N(float64(n))
}

// L is a text cell linking to u. A link that is not an absolute http or
// https URL is not linked and the cell keeps only its text. Empty text
// shows the address as text, without any user information, also past
// MaxLinks.
func L(text, u string) Cell { return Cell{Text: text, Link: u} }

// Style ids in styles.xml cellXfs.
const (
	styleDefault   = 0
	styleHeader    = 1
	styleQuote     = 2 // quotePrefix: editing the cell keeps it text
	styleLink      = 3
	styleLinkQuote = 4
)

var fixedTime = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

const xmlHeader = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"

// Writer streams a workbook to an io.Writer. Create sheets with NewSheet,
// one at a time: starting a sheet finishes the previous one. Close writes
// the workbook parts. Errors are sticky: after one, every call returns it.
// A Writer is not safe for concurrent use.
type Writer struct {
	zw     *zip.Writer
	err    error
	used   map[string]bool
	sheets []sheetInfo
	cur    *SheetWriter
	closed bool
}

// sheetInfo is what the workbook part needs once a sheet is finished.
type sheetInfo struct {
	name  string
	ncols int // header width, 0 when there is no header
	rows  int // data rows
}

// NewWriter returns a Writer that writes to out. Close does not close out.
func NewWriter(out io.Writer) *Writer {
	used := map[string]bool{}
	for _, n := range reservedSheetNames {
		used[n] = true
	}
	return &Writer{zw: zip.NewWriter(out), used: used}
}

// create starts a zip entry with a fixed timestamp so output is byte-stable.
func (w *Writer) create(name string) (io.Writer, error) {
	f, err := w.zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: fixedTime})
	if err != nil {
		return nil, fmt.Errorf("xlsx: create %s: %w", name, err)
	}
	return f, nil
}

func (w *Writer) put(name, body string) error {
	f, err := w.create(name)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, xmlHeader+body); err != nil {
		return fmt.Errorf("xlsx: write %s: %w", name, err)
	}
	return nil
}

// fail records the first error and returns it.
func (w *Writer) fail(err error) error {
	if w.err == nil {
		w.err = err
	}
	return w.err
}

// NewSheet finishes the current sheet and starts a new one. The name is
// cleaned to Excel's rules (see SheetWriter.Name for the result). A header
// gives a bold frozen first row and an autofilter. widths[i] > 0 fixes the
// width of column i in characters. Other columns are sized from the header
// and the first rows.
func (w *Writer) NewSheet(name string, header []string, widths []float64) (*SheetWriter, error) {
	if w.err != nil {
		return nil, w.err
	}
	if w.closed {
		return nil, ErrClosed
	}
	if len(header) > MaxCols {
		return nil, ErrTooManyCols
	}
	if err := w.finishSheet(); err != nil {
		return nil, err
	}
	idx := len(w.sheets) + 1
	f, err := w.create(fmt.Sprintf("xl/worksheets/sheet%d.xml", idx))
	if err != nil {
		return nil, w.fail(err)
	}
	s := &SheetWriter{
		w:      w,
		idx:    idx,
		name:   sheetName(name, w.used),
		header: append([]string(nil), header...),
		widths: append([]float64(nil), widths...),
		out:    bufio.NewWriterSize(f, 64<<10),
	}
	w.cur = s
	return s, nil
}

// finishSheet ends the open sheet, if any.
func (w *Writer) finishSheet() error {
	s := w.cur
	if s == nil {
		return nil
	}
	w.cur = nil
	if err := s.finish(); err != nil {
		return w.fail(err)
	}
	w.sheets = append(w.sheets, sheetInfo{name: s.name, ncols: len(s.header), rows: s.rows})
	return nil
}

// Close finishes the open sheet, writes the workbook parts and the zip
// directory. A workbook needs at least one sheet, so an empty Writer gets
// one empty sheet named Sheet.
func (w *Writer) Close() error {
	if w.err != nil {
		return w.err
	}
	if w.closed {
		return ErrClosed
	}
	if err := w.finishSheet(); err != nil {
		return err
	}
	if len(w.sheets) == 0 {
		if _, err := w.NewSheet("Sheet", nil, nil); err != nil {
			return err
		}
		if err := w.finishSheet(); err != nil {
			return err
		}
	}
	w.closed = true
	for _, p := range workbookParts(w.sheets) {
		if err := w.put(p.name, p.body); err != nil {
			return w.fail(err)
		}
	}
	if err := w.zw.Close(); err != nil {
		return w.fail(fmt.Errorf("xlsx: close zip: %w", err))
	}
	return nil
}

// SheetWriter writes the rows of one sheet. It is valid until the next
// NewSheet or Close on its Writer.
type SheetWriter struct {
	w       *Writer
	idx     int
	name    string
	header  []string
	widths  []float64
	out     *bufio.Writer
	sample  [][]Cell // the first rows, held until the column widths are known
	started bool
	done    bool
	rows    int
	links   []link
	refs    []string // column letters, grown on demand
}

// link is one hyperlink, kept until the sheet ends because the hyperlinks
// element follows the rows and the targets live in a separate part.
type link struct{ ref, target string }

// Name is the sheet name as written, after Excel's rules were applied.
func (s *SheetWriter) Name() string { return s.name }

// Rows is the number of data rows written so far, the header not counted.
func (s *SheetWriter) Rows() int { return s.rows }

// firstRow is the sheet row number of the first data row.
func (s *SheetWriter) firstRow() int {
	if len(s.header) > 0 {
		return 2
	}
	return 1
}

// Row appends a data row. The cells are copied: the caller may reuse the
// slice. Once the sheet holds MaxRows rows, header included, Row returns
// ErrTooManyRows and the sheet stays valid.
func (s *SheetWriter) Row(cells ...Cell) error {
	if s.done || s.w.cur != s {
		return ErrClosed
	}
	if s.w.err != nil {
		return s.w.err
	}
	if s.firstRow()+s.rows > MaxRows {
		return ErrTooManyRows
	}
	if len(cells) > MaxCols {
		return ErrTooManyCols
	}
	s.rows++
	if !s.started {
		s.sample = append(s.sample, append([]Cell(nil), cells...))
		if len(s.sample) < sampleRows {
			return nil
		}
		return s.start()
	}
	s.writeRow(s.firstRow()+s.rows-1, cells)
	return s.flushErr()
}

// flushErr reports a write error that bufio holds from an earlier flush.
// bufio has no error accessor, but an empty write returns the held error.
func (s *SheetWriter) flushErr() error {
	if _, err := s.out.Write(nil); err != nil {
		return s.w.fail(fmt.Errorf("xlsx: write sheet %d: %w", s.idx, err))
	}
	return nil
}

// start writes everything before the rows that are still buffered: the
// sheet view, the column widths and the header. Then it writes the sample.
func (s *SheetWriter) start() error {
	s.started = true
	b := s.out
	b.WriteString(xmlHeader)
	b.WriteString(`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">`)
	// No dimension element: it would need the row count before the rows,
	// and it is optional.
	b.WriteString(`<sheetViews><sheetView workbookViewId="0">`)
	if len(s.header) > 0 {
		b.WriteString(`<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/><selection pane="bottomLeft" activeCell="A2" sqref="A2"/>`)
	}
	b.WriteString(`</sheetView></sheetViews><sheetFormatPr defaultRowHeight="15"/>`)
	if widths := s.columnWidths(); len(widths) > 0 {
		b.WriteString("<cols>")
		for i, wd := range widths {
			fmt.Fprintf(b, `<col min="%d" max="%d" width="%s" customWidth="1"/>`, i+1, i+1, strconv.FormatFloat(wd, 'f', 1, 64))
		}
		b.WriteString("</cols>")
	}
	b.WriteString("<sheetData>")
	if len(s.header) > 0 {
		b.WriteString(`<row r="1">`)
		for i, h := range s.header {
			s.writeCell(s.ref(i)+"1", T(h), styleHeader)
		}
		b.WriteString("</row>")
	}
	for j, r := range s.sample {
		s.writeRow(s.firstRow()+j, r)
	}
	s.sample = nil
	return s.flushErr()
}

// columnWidths returns one width per column seen in the header or sample.
func (s *SheetWriter) columnWidths() []float64 {
	ncol := len(s.header)
	for _, r := range s.sample {
		ncol = max(ncol, len(r))
	}
	// Widths past Excel's last column would make the file invalid.
	ncol = min(max(ncol, len(s.widths)), MaxCols)
	widths := make([]float64, ncol)
	for i := range widths {
		if i < len(s.widths) && s.widths[i] > 0 && !math.IsInf(s.widths[i], 0) {
			// At least one character: a width that prints as 0.0 hides the
			// column.
			widths[i] = min(max(s.widths[i], 1), maxCustomWidth)
			continue
		}
		wd := float64(minWidth)
		measure := func(t string) {
			wd = max(wd, float64(utf8.RuneCountInString(t))+2)
		}
		if i < len(s.header) {
			measure(s.header[i] + "  ") // room for the filter button
		}
		for _, r := range s.sample {
			if i < len(r) {
				measure(shownWidthText(r[i]))
			}
		}
		widths[i] = min(wd, maxWidth)
	}
	return widths
}

// shownWidthText is roughly what a cell displays, for sizing its column. A
// number counts too: in a column sized for text only, Excel shows a long
// number in exponent form or as ####.
func shownWidthText(c Cell) string {
	switch {
	case c.IsNum:
		return strconv.FormatFloat(c.Num, 'f', -1, 64)
	case c.Text == "":
		return c.Link
	}
	return c.Text
}

// ref returns the column letters of column i (0 is A, 26 is AA).
func (s *SheetWriter) ref(i int) string {
	for len(s.refs) <= i {
		s.refs = append(s.refs, colName(len(s.refs)))
	}
	return s.refs[i]
}

func colName(i int) string {
	n := ""
	for i++; i > 0; i = (i - 1) / 26 {
		n = string(rune('A'+(i-1)%26)) + n
	}
	return n
}

func (s *SheetWriter) writeRow(n int, cells []Cell) {
	num := strconv.Itoa(n)
	s.out.WriteString(`<row r="` + num + `">`)
	for i, c := range cells {
		s.writeCell(s.ref(i)+num, c, styleDefault)
	}
	s.out.WriteString("</row>")
}

// writeCell writes one cell. Text is always an inline string, never a
// formula. Numbers that have no XML number form become text.
func (s *SheetWriter) writeCell(ref string, c Cell, style int) {
	b := s.out
	if c.IsNum {
		if !math.IsNaN(c.Num) && !math.IsInf(c.Num, 0) {
			b.WriteString(`<c r="` + ref + `"><v>` + strconv.FormatFloat(c.Num, 'g', -1, 64) + `</v></c>`)
			return
		}
		c = T(strconv.FormatFloat(c.Num, 'g', -1, 64))
	}
	text := c.Text
	if c.Link != "" {
		target, ok := linkTarget(c.Link)
		if ok && len(s.links) < MaxLinks {
			s.links = append(s.links, link{ref: ref, target: target})
			style = styleLink
		}
		// A cell with no text of its own shows the address, also when it
		// cannot be a hyperlink (refused, or past MaxLinks).
		if text == "" {
			text = shownLink(c.Link, target, ok)
		}
	}
	t, _ := Clean(text)
	if formulaLike(t) {
		switch style {
		case styleDefault:
			style = styleQuote
		case styleLink:
			style = styleLinkQuote
		}
	}
	if t == "" && style == styleDefault {
		return
	}
	b.WriteString(`<c r="` + ref + `" t="inlineStr"`)
	if style != styleDefault {
		b.WriteString(` s="` + strconv.Itoa(style) + `"`)
	}
	b.WriteString(`><is><t`)
	if t != "" && (isXMLSpace(t[0]) || isXMLSpace(t[len(t)-1])) {
		b.WriteString(` xml:space="preserve"`)
	}
	b.WriteByte('>')
	escapeTo(b, t)
	b.WriteString(`</t></is></c>`)
}

func isXMLSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// finish writes the end of the sheet and its hyperlink relationships.
func (s *SheetWriter) finish() error {
	if s.done {
		return nil
	}
	s.done = true
	if !s.started {
		if err := s.start(); err != nil {
			return err
		}
	}
	b := s.out
	b.WriteString("</sheetData>")
	if len(s.header) > 0 {
		fmt.Fprintf(b, `<autoFilter ref="A1:%s%d"/>`, s.ref(len(s.header)-1), s.rows+1)
	}
	if len(s.links) > 0 {
		b.WriteString("<hyperlinks>")
		for i, l := range s.links {
			fmt.Fprintf(b, `<hyperlink ref="%s" r:id="rIdL%d"/>`, l.ref, i+1)
		}
		b.WriteString("</hyperlinks>")
	}
	b.WriteString(`<pageMargins left="0.7" right="0.7" top="0.75" bottom="0.75" header="0.3" footer="0.3"/></worksheet>`)
	if err := b.Flush(); err != nil {
		return fmt.Errorf("xlsx: write sheet %d: %w", s.idx, err)
	}
	if len(s.links) == 0 {
		return nil
	}
	f, err := s.w.create(fmt.Sprintf("xl/worksheets/_rels/sheet%d.xml.rels", s.idx))
	if err != nil {
		return err
	}
	rb := bufio.NewWriter(f)
	rb.WriteString(xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)
	for i, l := range s.links {
		fmt.Fprintf(rb, `<Relationship Id="rIdL%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="`, i+1)
		escapeTo(rb, l.target)
		rb.WriteString(`" TargetMode="External"/>`)
	}
	rb.WriteString(`</Relationships>`)
	s.links = nil
	if err := rb.Flush(); err != nil {
		return fmt.Errorf("xlsx: write sheet %d links: %w", s.idx, err)
	}
	return nil
}
