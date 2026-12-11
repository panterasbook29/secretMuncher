package main

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/report"
	"github.com/panterasbook29/secretMuncher/internal/run"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// TestReportXLSXFlag: muncher report writes report.xlsx by default and not
// with --no-xlsx.
func TestReportXLSXFlag(t *testing.T) {
	d, err := run.Create(filepath.Join(t.TempDir(), "run"), run.Config{Company: "Example Corp", Domains: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(d.DB())
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	logger := func() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
	xp := filepath.Join(d.Path, report.XLSXName)

	c := reportCmd(logger)
	c.SetArgs([]string{"--no-xlsx", d.Path})
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(xp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("--no-xlsx wrote %s: %v", xp, err)
	}
	if _, err := os.Stat(filepath.Join(d.Path, "findings.csv")); err != nil {
		t.Fatal(err)
	}

	c = reportCmd(logger)
	c.SetArgs([]string{d.Path})
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(xp); err != nil {
		t.Fatalf("report.xlsx not written by default: %v", err)
	}
	if f := runCmd(logger).Flags().Lookup("no-xlsx"); f == nil || f.DefValue != "false" {
		t.Fatal("run has no --no-xlsx flag")
	}
}

func TestPrintWorkbook(t *testing.T) {
	var out, errOut bytes.Buffer
	printWorkbook(&out, &errOut, "workbook: ", report.Written{XLSX: "/r/report.xlsx"})
	if out.String() != "workbook: /r/report.xlsx\n" || errOut.Len() != 0 {
		t.Errorf("written: out %q, err %q", out.String(), errOut.String())
	}
	out.Reset()
	printWorkbook(&out, &errOut, "", report.Written{XLSXErr: errors.New("disk full")})
	if out.Len() != 0 || !strings.Contains(errOut.String(), "warning: workbook not written: disk full") {
		t.Errorf("failed: out %q, err %q", out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	printWorkbook(&out, &errOut, "", report.Written{})
	if out.Len() != 0 || errOut.Len() != 0 {
		t.Errorf("turned off: out %q, err %q", out.String(), errOut.String())
	}
}
