package report

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/locctx"
)

// Connection-string family (R13-R15): credentialed URIs whose host or
// credentials are placeholders, SQL Server matches that are not connection
// strings, and curl -u/-H against reserved or loopback hosts.

// connURIRules are the detectors whose value is a credentialed URI
// (scheme://user:pass@host, LDAP "url\tuser\tpass", JDBC).
var connURIRules = map[string]bool{
	"URI": true, "FTP": true, "Postgres": true, "MongoDB": true, "Redis": true,
	"JDBC": true, "LDAP": true, "RabbitMQ": true, "SMTP": true, "SFTP": true,
}

// connSQLServerRule is TruffleHog's SQL Server detector: Raw is the password,
// RawV2 the sqlserver:// URL msdsn rebuilt from the matched key=value pairs.
const connSQLServerRule = "SQLServer"

// connOwnsPlaceholder reports rules whose placeholder signals come from this
// family (R13/R14) instead of the generic placeholder checks on the whole
// value (IsPlaceholder, sequential, self-describing, elided).
func connOwnsPlaceholder(rule string) bool {
	return connURIRules[rule] || rule == connSQLServerRule
}

// Context capture clips the value line to 240 bytes before and 160 after the
// value, and neighbour lines to 240 bytes. Slightly lower limits allow for
// clipping at a rune boundary.
const (
	connClipBefore = 237
	connClipAfter  = 157
	connClipLine   = 237
)

var (
	connReScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.\-]*$`)
	// connRePlaceholder: the shared placeholder pattern (triage.go).
	connRePlaceholder = rePlaceholder
	// Hosts that only appear in documentation and templates.
	connReHostStrong = regexp.MustCompile(`(?i)^(host|hostname|server|servername|myhost|yourhost|somehost(\.\w+)?|host\.com|domain\.com|test\.com|www|example(\.\w+)?|.*\.example(\.\w+)?|.*\.(test|invalid|localhost|example))$`)
	connReLoop       = regexp.MustCompile(`(?i)^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1)$`)
	// RFC 2606/6761 names: never a company system.
	connReReserved = regexp.MustCompile(`(?i)^([\w.-]+\.(test|example|invalid|localhost)|([\w-]+\.)*example\.(com|org|net))$`)
	// Template or self-declared fake credentials. $VAR is upper case only so
	// that a real password such as "$ummer2024" is not taken for a variable.
	connReCredTmpl = regexp.MustCompile(`(?i)^(fake\w*|dummy\w*|sample\w*|example\w*|your_?\w*|some_?(?:user|pass)\w*|xxx+|\*+|<[^>]+>|\[[^\]]+\]|\{\{.*\}\}|\$\{[^}]+\}|(?-i:\$[A-Z_][A-Z0-9_]*)|%[A-Za-z_]+%?|%s)$`)
	// Weak but real words: only count together with a placeholder or loopback host.
	connReCredWeak = regexp.MustCompile(`(?i)^(user(name)?|login|pass(word|wd)?|pwd|secret|changeme|change_me|test|demo|foo|bar|baz)$`)
	connReSelfFake = regexp.MustCompile(`(?i)^(fake|dummy|placeholder|redacted|sample|example)\w*$`)

	connReJDBCPrefix = regexp.MustCompile(`(?i)^jdbc:`)
	connReOracleThin = regexp.MustCompile(`(?i)^oracle:thin:([^/@:\s]*)/([^@\s]*)@(?://)?(\[[^\]\s]+\]|[^:/?#;\s]+)`)
	// connReParamStart: the start of a ;key= or ?key= parameter list (JDBC).
	connReParamStart  = regexp.MustCompile(`[;?][A-Za-z_][\w. ]*=`)
	connReParamPass   = regexp.MustCompile(`(?i)(?:^|[;?&])\s*(?:password|pwd)\s*=\s*([^;&]*)`)
	connReParamUser   = regexp.MustCompile(`(?i)(?:^|[;?&])\s*(?:user|username|user\s*id|uid)\s*=\s*([^;&]*)`)
	connReServerKey   = regexp.MustCompile(`(?i)\b(server|data source|address|addr|network address)\s*=|sqlserver://|mssql(\+\w+)?://|\btcp:`)
	connReQueryString = regexp.MustCompile(`=[^;&]*&[\w ]+=`)
	connReSQLi        = regexp.MustCompile(`(?i)/\*|\*/|--|'\s*or\s|union\s+select`)
	connReSQLPass     = regexp.MustCompile(`(?i)(?:^|[;&?\s"'])(?:password|pwd)\s*=\s*([^;&"'\s]*)`)

	// connReCurlURL: the host of every URL (any scheme: curl also speaks
	// smtp, imap, ldap, ...). The userinfo stops at '?' and '#' so that an '@'
	// in a query string is not taken for one.
	connReCurlURL = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.\-]{1,15}://(?:[^@/\s?#]*@)?(\[[^\]\s]+\]|[^/:\s"'<>` + "`" + `),;|\\?#]+)`)
	// connReCurlBare: a schemeless curl target (host.tld/..., host.tld:port,
	// a.b.c.d, localhost) as a whole argument.
	connReCurlBare = regexp.MustCompile(`^((?:[A-Za-z0-9][A-Za-z0-9-]*\.)+[A-Za-z]{2,63}|\d{1,3}(?:\.\d{1,3}){3}|localhost)(:\d{1,5})?(/\S*)?$`)
	// Common TLDs: a schemeless dotted name with neither a path nor a port
	// counts as a target only with one of these (not "sample.exe").
	connReCurlTLD = regexp.MustCompile(`(?i)\.(com|net|org|io|dev|app|cloud|co|us|uk|de|fr|nl|eu|ca|au|in|jp|info|biz|me|ai|gov|edu|mil|internal|local|corp|lan|lab|intra|test|example|invalid|localhost)$`)
	// A target in a variable or template ($BASE/x, ${HOST}:8080, "$API_URL", "$1").
	connReCurlVarTarget = regexp.MustCompile(`(?i)\$\{?\w+\}?(?:/|:\d)|\$\{?\w*(?:url|uri|host|endpoint|server|addr|domain)\w*\}?|["']\$\{?\d+\}?["']|\{\{[^}]*(?:url|uri|host|endpoint|server|addr|domain)[^}]*\}\}|%\w*(?:url|uri|host|endpoint|server|addr|domain)\w*%`)
	// curl proxy options: the proxy is not the target. Case-sensitive (-X is the method).
	connReCurlProxy = regexp.MustCompile(`(?:^|\s)(?:-x|--proxy|--preproxy|--socks4a?|--socks5(?:-hostname)?)(?:\s+|=)\S+`)
	connReCurl      = regexp.MustCompile(`(?i)\bcurl\b`)
	connReTunnel    = regexp.MustCompile(`(?im)port-forward|ssh\s+-\S*L|(?:^|\s)-L\s*\d+:|kubectl\s+proxy|start-session|iap-tunnel|cloud[-_]sql[-_]proxy|sshuttle|bastion\s+tunnel|\bsocat\s`)
)

// connAdjs: placeholder hosts and credentials in URIs, SQL Server matches
// that are not connection strings, curl -u against loopback or reserved hosts.
func connAdjs(s Signals, class string) []Adj {
	switch {
	case connURIRules[s.Rule]:
		return connURIAdjs(s)
	case s.Rule == connSQLServerRule:
		return connSQLServerAdjs(s)
	case strings.HasPrefix(s.Rule, "curl-auth"):
		return connCurlAdjs(s)
	case strings.HasPrefix(s.Rule, connKFRulePrefix):
		return connKFAdjs(s)
	}
	return nil
}

// connCreds is the user, password and host(s) of a credentialed URI.
// hasPass is false when the value names a user but no password at all.
type connCreds struct {
	user, pass string
	hasPass    bool
	hosts      []string
}

// R13: self-declared fake credentials, and placeholder or loopback hosts
// with template or weak credentials, are noise; a placeholder host or
// template credentials alone is -4 (placeholder family).
func connURIAdjs(s Signals) []Adj {
	c, ok := connParse(s.Rule, s.Secret)
	if !ok {
		c, ok = connParse(s.Rule, s.RawV2)
	}
	if !ok {
		return nil
	}
	return connJudge(c)
}

// connJudge applies R13 to parsed credentials and hosts.
func connJudge(c connCreds) []Adj {
	if connReSelfFake.MatchString(c.user) && connReSelfFake.MatchString(c.pass) {
		return []Adj{{Reason: "self-declared fake credentials", Outcome: OutcomeNoise}}
	}
	hostStrong, hostWeak := true, true // every host (MongoDB lists several)
	for _, h := range c.hosts {
		strong := connReHostStrong.MatchString(h) || connRePlaceholder.MatchString(h)
		hostStrong = hostStrong && strong
		hostWeak = hostWeak && (strong || connReLoop.MatchString(h))
	}
	credStrong := (c.hasPass && c.pass == "") || connReCredTmpl.MatchString(c.pass) ||
		connRePlaceholder.MatchString(c.pass) || connRePlaceholder.MatchString(c.user)
	credWeak := connReCredWeak.MatchString(c.pass)
	switch {
	case hostWeak && (credStrong || credWeak):
		return []Adj{{Reason: "placeholder connection string", Outcome: OutcomeNoise}}
	case hostStrong || credStrong:
		return []Adj{{Points: -4, Reason: "placeholder host or credentials", Placeholder: true}}
	}
	return nil
}

// connParse extracts credentials and hosts from a connection-string value:
// scheme://user:pass@host[,host2], LDAP "url\tuser\tpass" (TruffleHog's Raw),
// and JDBC (jdbc:sub://user:pass@host, ;user=..;password=.. or ?user=&password=
// parameters, jdbc:oracle:thin:user/pass@host). ok is false when no
// credentials or no host can be found.
func connParse(rule, v string) (connCreds, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return connCreds{}, false
	}
	if parts := strings.SplitN(v, "\t", 3); len(parts) == 3 {
		_, _, hosts, ok := connSplitURL(parts[0])
		if !ok || len(hosts) == 0 {
			return connCreds{}, false
		}
		return connCreds{user: connUnescape(parts[1]), pass: connUnescape(parts[2]), hasPass: true, hosts: hosts}, true
	}
	jdbc := false
	if loc := connReJDBCPrefix.FindStringIndex(v); loc != nil {
		jdbc, v = true, v[loc[1]:]
		if m := connReOracleThin.FindStringSubmatch(v); m != nil {
			return connCreds{user: m[1], pass: m[2], hasPass: true, hosts: []string{strings.Trim(m[3], "[]")}}, true
		}
	}
	jdbc = jdbc || rule == "JDBC"
	userinfo, hasAt, hosts, ok := connSplitURL(v)
	if !ok || len(hosts) == 0 {
		return connCreds{}, false
	}
	c := connCreds{hosts: hosts}
	if hasAt {
		user, pass, hasColon := strings.Cut(userinfo, ":")
		c.user, c.pass, c.hasPass = connUnescape(user), connUnescape(pass), hasColon
		if hasColon || !jdbc {
			return c, true
		}
	}
	if !jdbc {
		return connCreds{}, false
	}
	// JDBC: user and password as parameters (jdbc:mysql://root@host/db?password=..
	// keeps the user from the userinfo).
	rest := v[strings.Index(v, "://")+3:]
	pm := connReParamPass.FindStringSubmatch(rest)
	if pm == nil {
		return connCreds{}, false
	}
	c.pass, c.hasPass = connUnescape(strings.TrimSpace(pm[1])), true
	if um := connReParamUser.FindStringSubmatch(rest); um != nil {
		c.user = connUnescape(strings.TrimSpace(um[1]))
	}
	return c, true
}

// connSplitURL splits scheme://[userinfo@]hosts[/path][?query]. The userinfo
// ends at the last '@' of the authority (Postgres raw values are not
// percent-encoded, so a password may hold '@', '?' or '#'). A query after the
// first '@' is cut first so that '@' in a query does not count, and so is a
// ;key= or ?key= parameter list that starts before any '@' (JDBC).
func connSplitURL(v string) (userinfo string, hasAt bool, hosts []string, ok bool) {
	i := strings.Index(v, "://")
	if i <= 0 || !connReScheme.MatchString(v[:i]) {
		return "", false, nil, false
	}
	auth := v[i+3:]
	if j := strings.IndexAny(auth, " \t\r\n"); j >= 0 {
		auth = auth[:j]
	}
	if j := strings.IndexByte(auth, '/'); j >= 0 {
		auth = auth[:j]
	}
	first := strings.IndexByte(auth, '@')
	if loc := connReParamStart.FindStringIndex(auth); loc != nil && (first < 0 || loc[0] < first) {
		auth, first = auth[:loc[0]], -1
	}
	if first >= 0 {
		if j := strings.IndexAny(auth[first:], "?#"); j >= 0 {
			auth = auth[:first+j]
		}
	}
	hostport := auth
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		userinfo, hasAt, hostport = auth[:at], true, auth[at+1:]
	}
	if j := strings.IndexAny(hostport, "?#;"); j >= 0 {
		hostport = hostport[:j]
	}
	for _, hp := range strings.Split(hostport, ",") {
		var h string
		if strings.HasPrefix(hp, "[") {
			if j := strings.IndexByte(hp, ']'); j > 0 {
				h = hp[1:j]
			}
		} else {
			h, _, _ = strings.Cut(hp, ":")
		}
		if h = connUnescape(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	return userinfo, hasAt, hosts, true
}

// R14: TruffleHog's SQL Server pattern is any three key=value pairs. Without a
// server key within 3 lines, a SQL injection payload in a query string is
// noise, anything else -4. Without the line there is no evidence: no change;
// nor when the line was clipped (the server key may be outside the clip).
func connSQLServerAdjs(s Signals) []Adj {
	if s.Ctx == nil || strings.TrimSpace(s.Ctx.Line) == "" {
		return nil
	}
	if connReServerKey.MatchString(connWindow(s.Ctx)) {
		return nil
	}
	line := s.Ctx.Line
	pw := connUnescape(connSQLPassword(s))
	if (strings.Contains(line, "&amp;") || connReQueryString.MatchString(line)) && connReSQLi.MatchString(pw) {
		return []Adj{{Reason: "not a connection string", Outcome: OutcomeNoise}}
	}
	if connLineClipped(line, s.Secret) {
		return nil
	}
	return []Adj{{Points: -4, Reason: "connection string without server"}}
}

// connSQLPassword: the password from RawV2 (sqlserver://user:pass@host),
// else the stored secret (TruffleHog's Raw is the password; a whole
// connection string is parsed), else the password= key on the line.
func connSQLPassword(s Signals) string {
	if raw := strings.TrimSpace(s.RawV2); raw != "" {
		if u, err := url.Parse(raw); err == nil && u.User != nil {
			if p, ok := u.User.Password(); ok && p != "" {
				return p
			}
		}
	}
	if v := strings.TrimSpace(s.Secret); v != "" {
		if strings.Contains(v, ";") {
			if m := connReSQLPass.FindStringSubmatch(v); m != nil && m[1] != "" {
				return m[1]
			}
		}
		return v
	}
	if s.Ctx != nil {
		if m := connReSQLPass.FindStringSubmatch(s.Ctx.Line); m != nil {
			return m[1]
		}
	}
	return ""
}

// R15: curl with credentials against hosts that are all reserved names (-3),
// or all reserved or loopback with no tunnel nearby (-2). Uses the source
// line joined with its backslash continuations, never the gitleaks match
// (it can start at an earlier curl and ends before the target URL). When the
// command may extend past the captured text, or its target is a variable,
// there is no change.
func connCurlAdjs(s Signals) []Adj {
	if s.Ctx == nil || strings.TrimSpace(s.Ctx.Line) == "" {
		return nil
	}
	cmd, complete := connCurlCommand(s.Ctx, s.Secret)
	if !complete {
		return nil
	}
	text := connReCurlProxy.ReplaceAllString(cmd, " ")
	ms := connReCurlURL.FindAllStringSubmatch(text, -1)
	if len(ms) == 0 || connReCurlVarTarget.MatchString(text) {
		return nil
	}
	hosts := make([]string, 0, len(ms))
	for _, m := range ms {
		hosts = append(hosts, strings.Trim(m[1], "[]"))
	}
	// Schemeless targets ("curl -u a:b api.acme-corp.net/v1") count too.
	for _, tok := range strings.Fields(connReCurlURL.ReplaceAllString(text, " ")) {
		if h, ok := connCurlBareHost(strings.Trim(tok, `"'`)); ok {
			hosts = append(hosts, h)
		}
	}
	allReserved, allLocal := true, true
	for _, h := range hosts {
		reserved := connReReserved.MatchString(h)
		allReserved = allReserved && reserved
		allLocal = allLocal && (reserved || connReLoop.MatchString(h))
	}
	switch {
	case allReserved:
		return []Adj{{Points: -3, Reason: "reserved target"}}
	case allLocal && !connReTunnel.MatchString(connWindow(s.Ctx)):
		return []Adj{{Points: -2, Reason: "loopback target"}}
	}
	return nil
}

// connCurlBareHost: the host of a schemeless curl argument. A dotted name
// without a port or path must end in a common TLD, so that file arguments
// ("-T sample.exe", "-o out.json") are not taken for hosts.
func connCurlBareHost(tok string) (string, bool) {
	m := connReCurlBare.FindStringSubmatch(tok)
	if m == nil {
		return "", false
	}
	h := m[1]
	ip := strings.Trim(h, "0123456789.") == ""
	return h, m[2] != "" || m[3] != "" || ip || h == "localhost" || connReCurlTLD.MatchString(h)
}

// connCurlCommand joins the value line with the shell continuation lines
// around it (lines ending in a backslash). complete is false when the command
// may go on beyond the captured text (a clipped line, or a continuation past
// the ±3 line window) or its curl is not in the joined text (a multi-line
// command without backslashes, as in prose).
func connCurlCommand(c *locctx.Ctx, value string) (cmd string, complete bool) {
	if connLineClipped(c.Line, value) {
		return "", false
	}
	parts := []string{c.Line}
	for i := len(c.Prev) - 1; i >= 0 && connContinues(c.Prev[i]); i-- {
		parts = append([]string{c.Prev[i]}, parts...)
	}
	last, joinedNext := c.Line, false
	for _, n := range c.Next {
		if !connContinues(last) {
			break
		}
		parts = append(parts, n)
		last, joinedNext = n, true
	}
	cmd = strings.Join(parts, " ")
	switch {
	case connContinues(last) && len(c.Next) >= 3:
		return "", false
	case joinedNext && len(last) >= connClipLine:
		return "", false
	case !connReCurl.MatchString(cmd):
		return "", false
	}
	return cmd, true
}

// connLineClipped reports whether the value line may have been clipped by
// the context capture (240 bytes before the value, 160 after; the first 400
// bytes when the value is not on the line).
func connLineClipped(line, value string) bool {
	v := strings.TrimSpace(value)
	if j := strings.Index(line, v); v != "" && j >= 0 {
		return j >= connClipBefore || len(line)-j-len(v) >= connClipAfter
	}
	return len(line) >= connClipBefore+connClipAfter
}

func connContinues(line string) bool {
	return strings.HasSuffix(strings.TrimRight(line, " \t\r"), `\`)
}

// connWindow is the value line with up to 3 lines on each side.
func connWindow(c *locctx.Ctx) string {
	lines := make([]string, 0, len(c.Prev)+1+len(c.Next))
	lines = append(lines, c.Prev...)
	lines = append(lines, c.Line)
	lines = append(lines, c.Next...)
	return strings.Join(lines, "\n")
}

// connUnescape decodes valid %XX escapes and keeps anything else as is
// (url.PathUnescape fails on a single bad escape).
func connUnescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, lo := connUnhex(s[i+1]), connUnhex(s[i+2]); hi >= 0 && lo >= 0 {
				b.WriteByte(byte(hi<<4 | lo))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func connUnhex(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}
