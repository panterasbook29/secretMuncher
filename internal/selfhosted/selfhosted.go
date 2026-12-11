// Package selfhosted identifies self-hosted forges, CI servers and artifact
// stores on the assessed company's own hosts, and lists what they expose to an
// anonymous visitor.
//
// Everything here that sends a request goes through Client, the safe transport:
// it pins the resolved address, refuses non-public addresses unless the rules of
// engagement list them, never follows a redirect, never sends a credential and
// logs every request it sends. The classifiers and parsers are pure functions of
// recorded responses, so they are tested without any network.
//
// Nothing in this package decides whether probing is allowed at all. The caller
// only builds a Client when the operator passed --active.
package selfhosted

import (
	"errors"
	"time"
)

// Product is one self-hosted product. The values are the product part of the
// platform string `selfhosted:<product>` (CONVENTIONS.md "Names").
type Product string

const (
	ProductNone        Product = ""
	ProductGitLab      Product = "gitlab"
	ProductGitea       Product = "gitea"
	ProductForgejo     Product = "forgejo"
	ProductGogs        Product = "gogs"
	ProductBitbucketDC Product = "bitbucket-dc"
	ProductJenkins     Product = "jenkins"
	ProductSonarQube   Product = "sonarqube"
	ProductNexus       Product = "nexus"
	ProductArtifactory Product = "artifactory"
	ProductGerrit      Product = "gerrit"
	ProductDotGit      Product = "dotgit"
)

// Platform is the platform string for repos and services of a product.
func (p Product) Platform() string { return "selfhosted:" + string(p) }

// GiteaFamily reports whether the product speaks the Gitea API.
func (p Product) GiteaFamily() bool {
	return p == ProductGitea || p == ProductForgejo || p == ProductGogs
}

// State is what an anonymous visitor can do on an identified service.
type State string

const (
	StateOpen          State = "open"           // anonymous listing works and returns something
	StateEmpty         State = "empty"          // anonymous access works, nothing is public
	StateLoginRequired State = "login_required" // present, sign-in needed
	StateBlocked       State = "blocked"        // WAF challenge or block page
	StateTLSError      State = "tls_error"      // certificate did not verify
	StateUnknown       State = "unknown"
)

// Service is one identified origin.
type Service struct {
	Origin   string // https://host[:port]
	Product  Product
	Version  string
	State    State
	Evidence []string          // request URLs (no query) that proved it
	Data     map[string]string // R1 title, Server header, status, edition, notes
}

// Item is one listed thing: a repo, a project or a CI job.
type Item struct {
	Kind         string // "repo" or "ci_job"
	Key          string // <host>[:port]/<path>, the repo key of CONVENTIONS.md
	Name         string
	Path         string
	CloneURL     string // userinfo stripped, rewritten to the probed origin
	WebURL       string
	Visibility   string
	LastActivity time.Time
	Data         map[string]any
}

// Listing is the result of walking a paginated list.
type Listing struct {
	Items []Item
	Pages int
	// State is what the first page proved about anonymous access.
	State State
	Total int // server-reported total when the product sends one, else 0
	// Skipped counts entries dropped as unsafe or not public.
	Skipped int
	// Incomplete is set when the walk stopped before the end. Reason says why,
	// so the caller writes it as a gap. A gap is never silent.
	Incomplete bool
	Reason     string
}

// Errors returned by the transport and the list walkers. Callers turn each one
// into a gap row.
var (
	ErrHostNotAllowed   = errors.New("host not allowed by the rules of engagement")
	ErrAddrNotAllowed   = errors.New("host resolves to an address the policy refuses")
	ErrPortNotAllowed   = errors.New("port not allowed by the rules of engagement")
	ErrSchemeNotAllow   = errors.New("only http and https are allowed")
	ErrUserinfo         = errors.New("URL carries userinfo; it is never requested")
	ErrMethod           = errors.New("only GET and HEAD are allowed")
	ErrHeaderNotAllow   = errors.New("header not allowed on self-hosted requests")
	ErrRunBudget        = errors.New("self-hosted run request budget exhausted")
	ErrHostBudget       = errors.New("per-host request cap reached")
	ErrHostWallClock    = errors.New("per-host time budget exhausted")
	ErrRateLimited      = errors.New("rate limited: host stopped")
	ErrHostStopped      = errors.New("host stopped earlier in this run")
	ErrTruncated        = errors.New("response hit the size cap")
	ErrProxyStub        = errors.New("answer came from a fronting proxy, not the product")
	ErrNotProduct       = errors.New("response is not the expected product")
	ErrCrossOrigin      = errors.New("URL leaves the probed origin")
	ErrPermissivePolicy = errors.New("policy allows the unspecified address; AllowsIP must match explicit netblocks only")
)
