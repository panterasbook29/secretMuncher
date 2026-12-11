package bigquery

import (
	"fmt"
	"regexp"
	"strconv"
)

// BigQuery has no parameters for table names, and a wildcard's _TABLE_SUFFIX
// prunes tables only when it is a constant. Those values are spliced into SQL,
// so each passes a strict pattern first. Every other value is a parameter.
var (
	monthRe    = regexp.MustCompile(`^[0-9]{6}$`)
	dayRe      = regexp.MustCompile(`^[0-9]{8}$`)
	projectRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	datasetRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`) // length checked separately
	tableRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\*?$`)
	locationRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,62}$`)
	jobIDRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,1000}$`) // the API allows 1024, no muncher job comes near
	paramRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	domainRe   = regexp.MustCompile(`^[a-z0-9.-]+\.[a-z]{2,}$`)
)

// MonthSuffix checks a YYYYMM table suffix (GH Archive month tables) and
// returns it quoted as a SQL string literal.
func MonthSuffix(s string) (string, error) {
	if !monthRe.MatchString(s) {
		return "", fmt.Errorf("bigquery: month suffix %q is not YYYYMM", truncate(s, 20))
	}
	y, _ := strconv.Atoi(s[:4])
	m, _ := strconv.Atoi(s[4:])
	if y < 2011 || m < 1 || m > 12 {
		return "", fmt.Errorf("bigquery: month suffix %q is out of range", s)
	}
	return "'" + s + "'", nil
}

// DaySuffix checks a YYYYMMDD table suffix and returns it as a SQL literal.
func DaySuffix(s string) (string, error) {
	if !dayRe.MatchString(s) {
		return "", fmt.Errorf("bigquery: day suffix %q is not YYYYMMDD", truncate(s, 20))
	}
	if _, err := MonthSuffix(s[:6]); err != nil {
		return "", err
	}
	if d, _ := strconv.Atoi(s[6:]); d < 1 || d > 31 {
		return "", fmt.Errorf("bigquery: day suffix %q is out of range", s)
	}
	return "'" + s + "'", nil
}

// TableRef checks the parts of a table name and returns it backquoted, for
// example `githubarchive.month.*`. The table may end in one * for a wildcard.
func TableRef(project, dataset, table string) (string, error) {
	if err := checkProject(project); err != nil {
		return "", err
	}
	if len(dataset) > 1024 || !datasetRe.MatchString(dataset) {
		return "", fmt.Errorf("bigquery: dataset name %q refused", truncate(dataset, 40))
	}
	if len(table) > 1024 || (!tableRe.MatchString(table) && table != "*") {
		return "", fmt.Errorf("bigquery: table name %q refused", truncate(table, 40))
	}
	return "`" + project + "." + dataset + "." + table + "`", nil
}

// ValidDomain reports whether a domain is safe and well formed. Domains are
// query parameters, so this guards data quality, not the SQL.
func ValidDomain(d string) bool { return len(d) <= 253 && domainRe.MatchString(d) }

// checkProject accepts a Google Cloud project ID. It goes into URL paths and
// table references.
func checkProject(p string) error {
	if !projectRe.MatchString(p) {
		return fmt.Errorf("%w: project ID %q is not a valid Google Cloud project ID", ErrNotConfigured, truncate(p, 40))
	}
	return nil
}
