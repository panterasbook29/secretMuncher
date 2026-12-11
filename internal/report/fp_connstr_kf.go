package report

import (
	"regexp"
	"strings"
)

// Kingfisher's connection-string password rules (REVIEW.md C18) join the
// connection-string family. Their value is only the password, so the host
// and user come from the context line: ADO.NET / ODBC key=value pairs
// (Server=...;User Id=...;Password=...) or a JDBC URL with a password
// parameter. Then R13 judges them like a credentialed URI.

// connKFRulePrefix starts kingfisher.connection-string.password.{unquoted,
// single-quoted,double-quoted,odbc-braced,jdbc-query}.
const connKFRulePrefix = "kingfisher.connection-string.password."

var (
	// connKFReHost: a server key and its value, up to the next separator.
	connKFReHost = regexp.MustCompile(`(?i)(?:^|[;\s'"=(])(?:server|host|data[\t ]+source|address|addr|network[\t ]+address)[\t ]*=[\t ]*([^;'"{}\r\n]*)`)
	connKFReUser = regexp.MustCompile(`(?i)(?:^|[;\s'"])(?:user[\t ]*id|uid|user[\t ]*name|user)[\t ]*=[\t ]*([^;'"{}\r\n]*)`)
	// connKFReJDBC: the start of a JDBC URL.
	connKFReJDBC = regexp.MustCompile(`(?i)\bjdbc:`)
	// connKFReProto: SQL Server network library prefixes (tcp:host).
	connKFReProto = regexp.MustCompile(`(?i)^(?:tcp|np|lpc|admin):`)
)

// connKFAdjs applies R13 to a Kingfisher connection-string password. Without
// the line, or with no server key before the value, there is no evidence:
// no change.
func connKFAdjs(s Signals) []Adj {
	if s.Ctx == nil || strings.TrimSpace(s.Ctx.Line) == "" {
		return nil
	}
	c, ok := connKFParse(s.Ctx.Line, strings.TrimSpace(s.Secret))
	if !ok {
		return nil
	}
	return connJudge(c)
}

// connKFParse finds the connection string that holds the password on the
// line: the last JDBC URL or server key before the password's first
// occurrence (the whole line when the password is not on it).
func connKFParse(line, pass string) (connCreds, bool) {
	before := line
	if i := strings.Index(line, pass); pass != "" && i >= 0 {
		before = line[:i]
	}
	jdbc := connKFReJDBC.FindAllStringIndex(before, -1)
	hosts := connKFReHost.FindAllStringSubmatchIndex(before, -1)
	if len(jdbc) > 0 && (len(hosts) == 0 || jdbc[len(jdbc)-1][0] > hosts[len(hosts)-1][0]) {
		return connKFJDBC(line[jdbc[len(jdbc)-1][0]:], pass)
	}
	if len(hosts) == 0 {
		return connCreds{}, false
	}
	m := hosts[len(hosts)-1]
	h := connKFHost(line[m[2]:m[3]])
	if h == "" {
		return connCreds{}, false
	}
	c := connCreds{pass: strings.ReplaceAll(pass, "}}", "}"), hasPass: true, hosts: []string{h}}
	if um := connKFReUser.FindStringSubmatch(line[m[0]:]); um != nil {
		c.user = strings.TrimSpace(um[1])
	}
	return c, true
}

// connKFJDBC parses the JDBC URL that starts text, up to a space or quote.
func connKFJDBC(text, pass string) (connCreds, bool) {
	if j := strings.IndexAny(text, " \t\r\n'\"`<>"); j >= 0 {
		text = text[:j]
	}
	c, ok := connParse("JDBC", text)
	if ok && c.pass == "" {
		c.pass, c.hasPass = pass, true
	}
	return c, ok
}

// connKFHost reduces a server value to its host: no network library prefix,
// port (",1433" or ":1433") or named instance ("\SQLEXPRESS"). LocalDB and
// "." are the local machine.
func connKFHost(v string) string {
	v = connKFReProto.ReplaceAllString(strings.TrimSpace(v), "")
	if i := strings.IndexAny(v, `,\`); i >= 0 {
		v = v[:i]
	}
	if strings.HasPrefix(v, "[") {
		if j := strings.IndexByte(v, ']'); j > 0 {
			return v[1:j]
		}
	}
	if h, _, ok := strings.Cut(v, ":"); ok && strings.Count(v, ":") == 1 {
		v = h
	}
	v = strings.TrimSpace(v)
	if v == "." || strings.EqualFold(v, "(local)") || strings.EqualFold(v, "(localdb)") {
		return "localhost"
	}
	return v
}
