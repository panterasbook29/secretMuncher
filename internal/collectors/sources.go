package collectors

// Source names group collectors by the outside service they depend on, so the
// operator can turn a service off with --disable (run.Config.Sources). A
// collector with no Source method cannot be turned off: it is local work
// (variants) or shared plumbing whose inputs have sources of their own
// (code_mirror).
const (
	SrcHomepage   = "homepage"
	SrcWikidata   = "wikidata"
	SrcCrtSh      = "crtsh"
	SrcGitHub     = "github"
	SrcATS        = "ats"
	SrcHoardd     = "hoardd"
	SrcHunter     = "hunter"
	SrcSERP       = "serp"
	SrcGravatar   = "gravatar"
	SrcForges     = "forges"
	SrcGitleaks   = "gitleaks"
	SrcTrufflehog = "trufflehog"
	SrcKingfisher = "kingfisher"
)

func (Homepage) Source() string       { return SrcHomepage }
func (Wikidata) Source() string       { return SrcWikidata }
func (CrtSh) Source() string          { return SrcCrtSh }
func (GHOrgSearch) Source() string    { return SrcGitHub }
func (GHOwnerProfile) Source() string { return SrcGitHub }
func (GHOwnerRepos) Source() string   { return SrcGitHub }
func (ATS) Source() string            { return SrcATS }
func (GHContributors) Source() string { return SrcGitHub }
func (GitAuthors) Source() string     { return SrcGitHub }
func (Hoardd) Source() string         { return SrcHoardd }
func (Hunter) Source() string         { return SrcHunter }
func (LinkedInSERP) Source() string   { return SrcSERP }
func (GHUserProfile) Source() string  { return SrcGitHub }
func (GHCommitEmail) Source() string  { return SrcGitHub }
func (Gravatar) Source() string       { return SrcGravatar }
func (GHNameSearch) Source() string   { return SrcGitHub }
func (OtherForges) Source() string    { return SrcForges }
func (GHAccountRepos) Source() string { return SrcGitHub }
func (GHCodeSearch) Source() string   { return SrcGitHub }

// Source of a scanner is the tool itself.
func (s Scanner) Source() string { return s.Tool }
