package report

import "strings"

// SourceGit is Signals.Source for a real git repo. Synthetic repos built from
// artifacts carry their data.artifact kind instead (npm, pypi, gha, ...).
const SourceGit = "git"

// sourceOf is the Signals.Source of a repo's findings.
func sourceOf(artifact string) string {
	if artifact == "" {
		return SourceGit
	}
	return artifact
}

// Kingfisher rule id prefixes. Its betterleaks.* rules are gitleaks' rules
// (214 of gitleaks' 222 ids are the same regex), kingfisher.* and veles.*
// are its own.
const (
	kfBetterleaks = "betterleaks."
	kfOwn         = "kingfisher."
	kfVeles       = "veles."
)

// Scanner families (REVIEW.md C18): two scanners that run the same rule set
// are not independent evidence.
const (
	FamilyGitleaks   = "gitleaks"   // gitleaks, and Kingfisher's betterleaks.* rules
	FamilyKingfisher = "kingfisher" // Kingfisher's own kingfisher.* and veles.* rules
	FamilyTrufflehog = "trufflehog"
)

// CanonRule maps a rule id onto the gitleaks-keyed rule tables: Kingfisher's
// "betterleaks." prefix is stripped (the scanner wrapper normally strips it
// already). Other ids are unchanged.
func CanonRule(rule string) string {
	return strings.TrimPrefix(rule, kfBetterleaks)
}

// ScannerFamily is the family a finding counts in for the "both scanners"
// bonus and for keywordAssigned: gitleaks plus a Kingfisher betterleaks rule
// on one value is one family, Kingfisher's own rules plus TruffleHog is two.
// A Kingfisher id without one of its own prefixes is a betterleaks rule whose
// prefix was stripped.
func ScannerFamily(scanner, rule string) string {
	if scanner != "kingfisher" {
		return scanner
	}
	if strings.HasPrefix(rule, kfOwn) || strings.HasPrefix(rule, kfVeles) {
		return FamilyKingfisher
	}
	return FamilyGitleaks
}
