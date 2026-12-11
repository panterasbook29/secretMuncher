package report

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/locctx"
)

// All values below are synthetic.

func connLine(line string, prev, next []string) *locctx.Ctx {
	return &locctx.Ctx{Kind: "text", Literal: true, Line: line, Prev: prev, Next: next}
}

var (
	connNoiseFake  = []Adj{{Reason: "self-declared fake credentials", Outcome: OutcomeNoise}}
	connNoisePH    = []Adj{{Reason: "placeholder connection string", Outcome: OutcomeNoise}}
	connMinus4     = []Adj{{Points: -4, Reason: "placeholder host or credentials", Placeholder: true}}
	connNoiseSQL   = []Adj{{Reason: "not a connection string", Outcome: OutcomeNoise}}
	connNoServer   = []Adj{{Points: -4, Reason: "connection string without server"}}
	connReserved   = []Adj{{Points: -3, Reason: "reserved target"}}
	connLoopback   = []Adj{{Points: -2, Reason: "loopback target"}}
	connSQLiPass   = "x' or 1=1--"
	connSQLiEsc    = "x%27%20or%201%3D1--"
	connSQLiLine   = "/item?id=1&amp;pwd=" + connSQLiEsc
	connSQLiRawV2  = (&url.URL{Scheme: "sqlserver", Host: "localhost", User: url.UserPassword("", connSQLiPass), RawQuery: "disableRetry=false"}).String()
	connRealRawV2  = (&url.URL{Scheme: "sqlserver", Host: "sql01.acme-corp.net:1433", User: url.UserPassword("svc", "Q7mZpL2xVb")}).String()
	connCurlLoop   = "curl -u admin:Q7mZpL2x http://127.0.0.1:8080/api"
	connCurlReal   = "curl -u admin:Q7mZpL2x https://api.acme-corp.net/v1"
	connCurlReserv = "curl -u a:Q7mZpL2x https://api.example.com/"
)

func TestConnURI(t *testing.T) {
	cases := []struct {
		name   string
		rule   string
		secret string
		rawV2  string
		want   []Adj
	}{
		// fp_rules.md TESTS R13
		{"loopback host, weak password", "Postgres", "postgres://user:password@localhost:5432/app", "", connNoisePH},
		{"reserved host, real password", "Postgres", "postgres://svc:Q7mZpL2xVb@db.example.com/app", "", connMinus4},
		{"IP host, real password", "Postgres", "postgres://svc:Q7mZpL2xVb@10.20.30.40/app", "", nil},
		{"self-declared fake", "Postgres", "postgres://fakeuser:fakepass@db.internal.test/app", "", connNoiseFake},

		// true positives that must stay
		{"loopback alone stays", "Postgres", "postgresql://svc:Q7mZpL2xVb@127.0.0.1:5432", "", nil},
		{"weak password on a real host stays", "FTP", "ftp://admin:password@ftp.acme-corp.net", "", nil},
		{"real password starting with $", "MongoDB", "mongodb://app:$ummer2024@db1.acme-corp.net,db2.acme-corp.net/app", "", nil},
		{"one real host among loopback", "MongoDB", "mongodb://user:password@localhost:27017,db2.acme-corp.net:27017/app", "", nil},
		{"jdbc params on a real host", "JDBC", "jdbc:sqlserver://sql01.acme-corp.net:1433;databaseName=app;user=svc;password=Q7mZpL2xVb", "", nil},
		{"ldap real bind", "LDAP", "ldaps://dc01.acme-corp.net:636\tcn=svc,ou=apps,dc=acme,dc=net\tQ7mZpL2xVb", "", nil},
		{"internal single-label host", "Redis", "redis://svc:Q7mZpL2xVb@cache01:6379", "", nil},
		{"password with @ (unencoded)", "Postgres", "postgresql://svc:Q7m@Zp2xVb@localhost:5432", "", nil},
		{"only one fake side: -4, not noise", "URI", "https://fakeuser:Q7mZpL2xVb@api.acme-corp.net", "", connMinus4},
		{"fake inside a word is not a placeholder", "URI", "https://makefake:Q7mZpL2xVb@api.acme-corp.net", "", nil},

		// placeholder signals
		{"template password", "Redis", "redis://:${REDIS_PASSWORD}@cache.acme-corp.net:6379", "", connMinus4},
		{"env var password", "Redis", "redis://svc:$REDIS_PASS@cache.acme-corp.net:6379", "", connMinus4},
		{"angle-bracket password", "URI", "https://svc:<password>@api.acme-corp.net", "", connMinus4},
		{"empty password", "RabbitMQ", "amqp://guest:@mq.acme-corp.net:5672", "", connMinus4},
		{"placeholder host word", "RabbitMQ", "amqp://svc:Q7mZpL2xVb@your-rabbit-host:5672", "", connMinus4},
		{"doc host, weak password", "URI", "http://username:password@hostname", "", connNoisePH},
		{"doc host www", "URI", "https://bob:Q7mZpL2xVb@www", "", connMinus4},
		{"IPv6 loopback", "Redis", "redis://default:password@[::1]:6379", "", connNoisePH},
		{"jdbc loopback changeme", "JDBC", "jdbc:mysql://localhost:3306/app?user=root&password=changeme", "", connNoisePH},
		{"jdbc reserved host", "JDBC", "jdbc:sqlserver://sql.example.com:1433;user=svc;password=Q7mZpL2xVb", "", connMinus4},
		{"oracle thin template", "JDBC", "jdbc:oracle:thin:svc/<password>@db.acme-corp.net:1521:XE", "", connMinus4},
		{"ldap example DN and host", "LDAP", "ldap://ldap.example.com:389\tcn=admin,dc=example,dc=com\tpassword", "", connNoisePH},
		{"escaped self-declared fake", "URI", "https://fake%5Fuser:dummy%5Fpass@api.acme-corp.net", "", connNoiseFake},
		{"RawV2 fallback", "URI", "opaque", "https://user:pass@www/x", connNoisePH},

		// not this family
		{"unparseable", "URI", "not a uri", "", nil},
		{"other rule", "Github", "postgres://user:password@localhost:5432/app", "", nil},
	}
	for _, c := range cases {
		got := connAdjs(Signals{Rule: c.rule, Scanner: "trufflehog", Secret: c.secret, RawV2: c.rawV2}, ClassSpecific)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestConnParse(t *testing.T) {
	cases := []struct {
		rule, v    string
		user, pass string
		hosts      []string
		ok         bool
	}{
		{"Postgres", "postgresql://svc:Q7m@Zp2xVb@localhost:5432", "svc", "Q7m@Zp2xVb", []string{"localhost"}, true},
		{"URI", "https://u:p%40ss@api.acme-corp.net?next=a@b", "u", "p@ss", []string{"api.acme-corp.net"}, true},
		{"MongoDB", "mongodb://u:p@h1:27017,h2/app?replicaSet=rs", "u", "p", []string{"h1", "h2"}, true},
		{"Redis", "redis://:pw@[::1]:6379", "", "pw", []string{"::1"}, true},
		{"JDBC", "jdbc:sqlserver://db.acme-corp.net:1433;user id=sa;pwd=Q7mZ", "sa", "Q7mZ", []string{"db.acme-corp.net"}, true},
		{"JDBC", "jdbc:oracle:thin:scott/Q7mZ@//db.acme-corp.net:1521/XE", "scott", "Q7mZ", []string{"db.acme-corp.net"}, true},
		{"LDAP", "ldap://dc01.acme-corp.net\tcn=svc\tQ7mZ", "cn=svc", "Q7mZ", []string{"dc01.acme-corp.net"}, true},
		{"JDBC", "jdbc:postgresql://db.acme-corp.net:5432/app", "", "", nil, false},
		{"URI", "https://api.acme-corp.net/a@b", "", "", nil, false},
		{"URI", "mailto:someone@acme-corp.net", "", "", nil, false},
	}
	for _, c := range cases {
		got, ok := connParse(c.rule, c.v)
		if ok != c.ok || (ok && (got.user != c.user || got.pass != c.pass || !reflect.DeepEqual(got.hosts, c.hosts))) {
			t.Errorf("connParse(%q) = %+v %v, want user %q pass %q hosts %v %v", c.v, got, ok, c.user, c.pass, c.hosts, c.ok)
		}
	}
}

func TestConnSQLServer(t *testing.T) {
	cases := []struct {
		name   string
		secret string
		rawV2  string
		ctx    *locctx.Ctx
		want   []Adj
	}{
		// fp_rules.md TESTS R14
		{"SQLi payload in a query string", connSQLiEsc, connSQLiRawV2, connLine(connSQLiLine, nil, nil), connNoiseSQL},
		{"server key on the line", "Q7mZpL2xVb", connRealRawV2, connLine("Server=tcp:sql.corp.test;Password=Q7mZpL2xVb", nil, nil), nil},
		{"password alone", "Q7mZpL2xVb", "", connLine("Password=Q7mZpL2xVb", nil, nil), connNoServer},

		// password fallbacks for runs without RawV2
		{"no RawV2: secret is the password", connSQLiEsc, "", connLine(connSQLiLine, nil, nil), connNoiseSQL},
		{"no RawV2: secret is a connection string", "Uid=a;Pwd=" + connSQLiEsc + ";Database=b", "", connLine(connSQLiLine, nil, nil), connNoiseSQL},
		{"no RawV2, no secret: password from the line", "", "", connLine(connSQLiLine, nil, nil), connNoiseSQL},

		// true positives: server key nearby
		{"server key on the previous line", "Q7mZpL2xVb", "", connLine(`"User ID=svc;Password=Q7mZpL2xVb;Database=app";`, []string{`var cs = "Server=sql01.acme-corp.net;" +`}, nil), nil},
		{"data source on the next line", "Q7mZpL2xVb", "", connLine(`User ID=svc;Password=Q7mZpL2xVb;Database=app;`, nil, []string{"", "", `Data Source=sql01.acme-corp.net;`}), nil},
		{"jdbc url", "Q7mZpL2xVb", "", connLine("jdbc:sqlserver://db.acme-corp.net:1433;databaseName=app;user=sa;password=Q7mZpL2xVb", nil, nil), nil},

		// -4 but not noise
		{"query string, ordinary password", "Q7mZpL2xVb", "", connLine("/login?user=a&amp;pwd=Q7mZpL2xVb&amp;x=1", nil, nil), connNoServer},
		{"SQLi-looking password, no query string", "ab--cd", "", connLine("User ID=svc;Password=ab--cd;Database=app", nil, nil), connNoServer},

		// no evidence
		{"no context", "Q7mZpL2xVb", "", nil, nil},
		{"binary blob", "Q7mZpL2xVb", "", &locctx.Ctx{Kind: "binary"}, nil},
	}
	for _, c := range cases {
		got := connAdjs(Signals{Rule: "SQLServer", Scanner: "trufflehog", Secret: c.secret, RawV2: c.rawV2, Ctx: c.ctx}, ClassSpecific)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestConnCurl(t *testing.T) {
	cases := []struct {
		name string
		rule string
		ctx  *locctx.Ctx
		want []Adj
	}{
		// fp_rules.md TESTS R15
		{"loopback", "curl-auth-user", connLine(connCurlLoop, nil, nil), connLoopback},
		{"loopback after port-forward", "curl-auth-user", connLine(connCurlLoop, []string{"kubectl port-forward svc/api 8080:80", ""}, nil), nil},
		{"reserved", "curl-auth-user", connLine(connCurlReserv, nil, nil), connReserved},

		// true positives
		{"real host", "curl-auth-user", connLine(connCurlReal, nil, nil), nil},
		{"loopback and real host", "curl-auth-user", connLine("curl -u admin:Q7mZpL2x http://localhost:9200 https://api.acme-corp.net", nil, nil), nil},
		{"loopback proxy, schemeless real target", "curl-auth-user", connLine("curl -x http://127.0.0.1:8080 -u admin:Q7mZpL2x api.acme-corp.net/v1", nil, nil), nil},
		{"loopback via proxy flag only", "curl-auth-user", connLine("curl --proxy=http://localhost:3128 -u admin:Q7mZpL2x https://api.acme-corp.net", nil, nil), nil},
		{"continuation to a real host", "curl-auth-user", connLine(`curl -u admin:Q7mZpL2x http://localhost:8080 \`, nil, []string{"  https://api.acme-corp.net/v1"}), nil},
		{"ssh tunnel", "curl-auth-user", connLine(connCurlLoop, []string{"ssh -fNL 8080:api.internal:80 bastion"}, nil), nil},
		{"ssh -L after host", "curl-auth-user", connLine(connCurlLoop, nil, []string{"# needs: ssh bastion -L 8080:api.internal:80"}), nil},
		{"ssm session", "curl-auth-user", connLine(connCurlLoop, []string{"aws ssm start-session --target i-0abc --document-name AWS-StartPortForwardingSession"}, nil), nil},
		{"no URL", "curl-auth-user", connLine("curl -u admin:Q7mZpL2x", nil, nil), nil},
		{"no context", "curl-auth-user", nil, nil},

		// demotions
		{"-X is the method, not a proxy", "curl-auth-user", connLine("curl -X POST -u admin:Q7mZpL2x http://localhost:8080/api", nil, nil), connLoopback},
		{"continuation from earlier lines", "curl-auth-user", connLine(`  -u admin:Q7mZpL2x \`, []string{"# call the api", `curl -s \`}, []string{"  http://localhost:8080/api"}), connLoopback},
		{"reserved .test", "curl-auth-user", connLine("curl -u a:Q7mZpL2x http://svc.lab.test:8080", nil, nil), connReserved},
		{"IPv6 loopback", "curl-auth-user", connLine("curl -u a:Q7mZpL2x http://[::1]:8080/", nil, nil), connLoopback},
		{"reserved and loopback", "curl-auth-user", connLine("curl -u a:Q7mZpL2x http://localhost:1 https://api.example.com", nil, nil), connLoopback},
		{"header rule", "curl-auth-header", connLine("curl -H 'Authorization: Bearer Q7mZpL2xVb9KtR4n' http://localhost:3000/api", nil, nil), connLoopback},
		{"markdown backticks", "curl-auth-user", connLine("`curl -u admin:Q7mZpL2x http://localhost`", nil, nil), connLoopback},
	}
	for _, c := range cases {
		got := connAdjs(Signals{Rule: c.rule, Scanner: "gitleaks", Secret: "admin:Q7mZpL2x", Ctx: c.ctx}, ClassSpecific)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

// Through Rank: outcomes and the placeholder cap. Scores are compared with a
// control location so that the other families' adjustments cancel out.
func TestConnRank(t *testing.T) {
	pg := func(v string) Signals {
		return Signals{Rule: "Postgres", Scanner: "trufflehog", Secret: v, RawV2: v, File: "deploy/app.env", Scanners: 1}
	}
	for v, why := range map[string]string{
		"postgres://user:password@localhost:5432/app":       "placeholder connection string",
		"postgres://fakeuser:fakepass@db.internal.test/app": "self-declared fake credentials",
	} {
		r := Rank(pg(v))
		if r.Outcome != OutcomeNoise || r.Why != why {
			t.Errorf("%s: outcome %q (%q), want noise (%q)", v, r.Outcome, r.Why, why)
		}
	}
	if r := Rank(pg("postgres://svc:Q7mZpL2xVb@10.20.30.40/app")); r.Outcome != "" {
		t.Errorf("real URI: outcome %q (%q)", r.Outcome, r.Why)
	}
	got := Rank(pg("postgres://svc:Q7mZpL2xVb@db.example.com/app")).Score - Rank(pg("postgres://svc:Q7mZpL2xVb@db.acme-corp.net/app")).Score
	if got != -4 {
		t.Errorf("placeholder host: delta %g, want -4 (one placeholder signal)", got)
	}

	sql := func(line string) Signals {
		return Signals{Rule: "SQLServer", Scanner: "trufflehog", Secret: connSQLiEsc, RawV2: connSQLiRawV2, File: "app/views.py", Ctx: connLine(line, nil, nil)}
	}
	if r := Rank(sql(connSQLiLine)); r.Outcome != OutcomeNoise || r.Why != "not a connection string" {
		t.Errorf("SQLi query string: outcome %q (%q)", r.Outcome, r.Why)
	}

	curl := func(line string) Signals {
		return Signals{Rule: "curl-auth-user", Scanner: "gitleaks", Secret: "admin:Q7mZpL2x", Match: line, File: "ops/runbook.sh", Ctx: connLine(line, nil, nil)}
	}
	if d := Rank(curl(connCurlLoop)).Score - Rank(curl(connCurlReal)).Score; d != -2 {
		t.Errorf("loopback curl: delta %g, want -2", d)
	}
	if d := Rank(curl(connCurlReserv)).Score - Rank(curl(connCurlReal)).Score; d != -3 {
		t.Errorf("reserved curl: delta %g, want -3", d)
	}
}

func TestConnHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"":                "",
		"plain":           "plain",
		"%41%42":          "AB",
		"a%zzb%":          "a%zzb%",
		"%2":              "%2",
		connSQLiEsc:       connSQLiPass,
		"x%27%2F*&amp;x=": "x'/*&amp;x=",
	} {
		if got := connUnescape(in); got != want {
			t.Errorf("connUnescape(%q) = %q, want %q", in, got, want)
		}
	}
	for rule, want := range map[string]bool{"URI": true, "Postgres": true, "SQLServer": true, "curl-auth-user": false, "generic-api-key": false} {
		if connOwnsPlaceholder(rule) != want {
			t.Errorf("connOwnsPlaceholder(%q) = %v", rule, !want)
		}
	}
	if !connReCredTmpl.MatchString("$DB_PASS") || connReCredTmpl.MatchString("$ummer2024") {
		t.Error("$VAR template must be upper case only")
	}
}

// Review additions: true positives that must keep their score, parser edge
// cases, incomplete curl commands and inputs that must not panic.
func TestConnTruePositives(t *testing.T) {
	uris := []struct{ rule, v string }{
		{"Postgres", "postgresql://app_rw:Xk29pQ7mZ1vRtN4w@pg-prod-01.acme-corp.net:5432/orders"},
		{"Postgres", "postgresql://app:Xk29pQ7mZ1vRtN4w@127.0.0.1:5432/app"}, // Cloud SQL proxy, tunnels
		{"MongoDB", "mongodb+srv://svc:" + "Q7mZpL2xVb9KtR4n@cluster0.ab1cd.mongodb.net/app?retryWrites=true&w=majority"},
		{"Redis", "redis://:Q7mZpL2xVb9KtR4n@127.0.0.1:6379"},
		{"Redis", "rediss://:Q7mZ/pL2x+Vb9KtR4nWc8YhJ3sDf6GaE1uXk29pQ7mZ1v=@acme.redis.cache.windows.net:6380"},
		{"FTP", "ftp://deploy:Xk29pQ7mZ1vR@ftp.acme-corp.net"},
		{"RabbitMQ", "amqps://svc:Xk29pQ7mZ1vR@mq.acme-corp.net:5671/vhost"},
		{"URI", "https://Q7mZpL2xVb9KtR4nWc8YhJ3s@api.acme-corp.net"}, // token as user, no password
		{"URI", "https://svc:Xk29pQ7mZ1vR@api.acme-corp.net/v1?redirect=a@b"},
		{"JDBC", "jdbc:mysql://root@db.acme-corp.net:3306/app?password=Xk29pQ7mZ1vR"},
		{"JDBC", "jdbc:sqlserver://sql01.acme-corp.net:1433;databaseName=exampledb;user=sa;password=Q7m@Zp2xVb"},
		{"JDBC", "jdbc:postgresql://db.acme-corp.net/app?user=svc&password=Xk29pQ7mZ1vR&ssl=true"},
		{"JDBC", "jdbc:oracle:thin:svc/Xk29pQ7mZ1vR@//db.acme-corp.net:1521/ORCL"},
		{"LDAP", "ldaps://dc01.acme-corp.net:636\tcn=svc-ldap,ou=apps,dc=acme,dc=net\tXk29pQ7mZ1vR"},
		{"MongoDB", "mongodb://svc:Xk29pQ7mZ1vR@localhost:27017,db2.acme-corp.net:27017/app?replicaSet=rs0"},
	}
	for _, c := range uris {
		s := Signals{Rule: c.rule, Scanner: "trufflehog", Secret: c.v, RawV2: c.v, File: "deploy/app.env", Scanners: 1, InHead: true}
		if got := connAdjs(s, ClassSpecific); got != nil {
			t.Errorf("%s %q: got %+v, want no adjustment", c.rule, c.v, got)
		}
		if r := Rank(s); r.Outcome != "" {
			t.Errorf("%s %q: outcome %q (%q)", c.rule, c.v, r.Outcome, r.Why)
		}
	}
	// Real SQL Server connection strings keep their score.
	for _, line := range []string{
		`"DefaultConnection": "Server=sql01.acme-corp.net;Database=app;User Id=svc;Password=Xk29pQ7mZ1vR;"`,
		`<add name="db" connectionString="Data Source=sql01;Initial Catalog=app;User ID=svc;Password=Xk29pQ7mZ1vR" />`,
		`jdbc:sqlserver://sql01.acme-corp.net:1433;databaseName=app;user=svc;password=Xk29pQ7mZ1vR`,
	} {
		s := Signals{Rule: "SQLServer", Scanner: "trufflehog", Secret: "Xk29pQ7mZ1vR", Ctx: connLine(line, nil, nil)}
		if got := connAdjs(s, ClassSpecific); got != nil {
			t.Errorf("SQLServer %q: got %+v", line, got)
		}
	}
}

func TestConnParseEdges(t *testing.T) {
	cases := []struct {
		rule, v    string
		user, pass string
		hosts      []string
		ok         bool
	}{
		// a ;key= list before the '@' of a password ends the authority
		{"JDBC", "jdbc:sqlserver://sql01.acme-corp.net:1433;databaseName=x;user=sa;password=Q7m@Zp", "sa", "Q7m@Zp", []string{"sql01.acme-corp.net"}, true},
		// user in the userinfo, password as a parameter
		{"JDBC", "jdbc:mysql://root@db.acme-corp.net:3306/app?password=Q7mZ", "root", "Q7mZ", []string{"db.acme-corp.net"}, true},
		{"JDBC", "jdbc:mysql://db.acme-corp.net:3306?user=root&password=Q7m@Z", "root", "Q7m@Z", []string{"db.acme-corp.net"}, true},
		// no password anywhere
		{"JDBC", "jdbc:mysql://root@db.acme-corp.net:3306/app", "", "", nil, false},
		{"JDBC", "jdbc:oracle:thin:@db.acme-corp.net:1521:XE", "", "", nil, false},
		// token as the user
		{"URI", "https://Q7mZpL2xVb@api.acme-corp.net", "Q7mZpL2xVb", "", []string{"api.acme-corp.net"}, true},
		// unencoded '?' and '#' in a Postgres raw password
		{"Postgres", "postgresql://svc:ab#c?d@db.acme-corp.net:5432", "svc", "ab#c?d", []string{"db.acme-corp.net"}, true},
	}
	for _, c := range cases {
		got, ok := connParse(c.rule, c.v)
		if ok != c.ok || (ok && (got.user != c.user || got.pass != c.pass || !reflect.DeepEqual(got.hosts, c.hosts))) {
			t.Errorf("connParse(%q) = %+v %v, want user %q pass %q hosts %v %v", c.v, got, ok, c.user, c.pass, c.hosts, c.ok)
		}
	}
	// A user without a password is not an "empty password" placeholder.
	if got := connAdjs(Signals{Rule: "URI", Secret: "https://Q7mZpL2xVb@localhost"}, ClassSpecific); got != nil {
		t.Errorf("token-as-user on loopback: got %+v", got)
	}
	// An explicit empty password is.
	if got := connAdjs(Signals{Rule: "URI", Secret: "https://svc:@localhost"}, ClassSpecific); !reflect.DeepEqual(got, connNoisePH) {
		t.Errorf("explicit empty password on loopback: got %+v", got)
	}
}

func TestConnCurlIncomplete(t *testing.T) {
	long := " -d '" + strings.Repeat("a", 170) + "'"
	cases := []struct {
		name string
		ctx  *locctx.Ctx
		want []Adj
	}{
		// the real target is not a scheme URL, or is a variable
		{"variable target", connLine(`curl -u admin:Q7mZpL2x -e http://localhost "$API_URL/v1"`, nil, nil), nil},
		{"variable host", connLine(`curl -u admin:Q7mZpL2x -e http://localhost ${HOST}:8443/v1`, nil, nil), nil},
		{"positional target", connLine(`curl -u admin:Q7mZpL2x -e http://localhost "$1"`, nil, nil), nil},
		{"schemeless target with path", connLine("curl -u admin:Q7mZpL2x -e http://localhost api.acme-corp.net/v1", nil, nil), nil},
		{"schemeless target, bare name", connLine("curl -u admin:Q7mZpL2x -e http://localhost api.acme-corp.net", nil, nil), nil},
		{"schemeless IP target", connLine("curl -u admin:Q7mZpL2x -e http://localhost 10.1.2.3:8080", nil, nil), nil},
		{"other scheme target", connLine(`curl --url "smtps://smtp.acme-corp.net" -e http://localhost --user ops:Q7mZpL2x`, nil, nil), nil},
		{"@ in a query string", connLine(`curl -u admin:Q7mZpL2x "https://api.acme-corp.net?email=ops@localhost"`, nil, nil), nil},
		// the command may go on beyond what was captured
		{"line clipped after the value", connLine("curl -u admin:Q7mZpL2x -e http://localhost"+long, nil, nil), nil},
		{"line clipped before the value", connLine("curl -e http://localhost -H 'X: "+strings.Repeat("b", 240)+"' -u admin:Q7mZpL2x", nil, nil), nil},
		{"continuation past the window", connLine(`curl -u admin:Q7mZpL2x http://localhost \`, nil, []string{`  -H 'a: b' \`, `  -H 'c: d' \`, `  -H 'e: f' \`}), nil},
		{"last joined line clipped", connLine(`curl -u admin:Q7mZpL2x http://localhost \`, nil, []string{"  -d '" + strings.Repeat("c", 240)}), nil},
		{"multi-line prose command without backslashes", connLine("  -u admin:Q7mZpL2x -e http://localhost", []string{"curl https://api.acme-corp.net/v1"}, nil), nil},
		{"proxy-tunnelled: cloud sql proxy", connLine(connCurlLoop, []string{"cloud-sql-proxy acme:us:db &"}, nil), nil},

		// still demoted
		{"schemeless loopback", connLine("curl -u admin:Q7mZpL2x -e http://localhost localhost:9200/_cat", nil, nil), connLoopback},
		{"file arguments are not hosts", connLine("curl -T sample.exe ftp://localhost --user admin:Q7mZpL2x -o out.json", nil, nil), connLoopback},
		{"other scheme loopback", connLine("curl -u admin:Q7mZpL2x imaps://localhost/INBOX", nil, nil), connLoopback},
		{"continuation ends at end of file", connLine(`curl -u admin:Q7mZpL2x \`, nil, []string{"  http://localhost:8080/api"}), connLoopback},
		{"plain variable elsewhere", connLine(`curl -u admin:Q7mZpL2x -H "X-Request-Id: $RID" http://localhost:8080/api`, nil, nil), connLoopback},
	}
	for _, c := range cases {
		got := connAdjs(Signals{Rule: "curl-auth-user", Scanner: "gitleaks", Secret: "admin:Q7mZpL2x", Ctx: c.ctx}, ClassSpecific)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
	for tok, want := range map[string]bool{
		"api.acme-corp.net": true, "api.acme-corp.net/v1": true, "10.1.2.3": true, "localhost": true, "db.internal:5432": true,
		"sample.exe": false, "out.json": false, "ca.pem": false, "curl/8.5.0": false, "--http1.1": false, "admin:Q7mZpL2x": false, "1.5": false,
	} {
		if _, got := connCurlBareHost(tok); got != want {
			t.Errorf("connCurlBareHost(%q) = %v, want %v", tok, got, want)
		}
	}
}

func TestConnSQLServerClipped(t *testing.T) {
	pad := strings.Repeat("k", 170)
	// No server key visible on a clipped line: it may be outside the clip.
	s := Signals{Rule: "SQLServer", Secret: "Xk29pQ7mZ1vR", Ctx: connLine("User ID=svc;Password=Xk29pQ7mZ1vR;Database=app;"+pad, nil, nil)}
	if got := connAdjs(s, ClassSpecific); got != nil {
		t.Errorf("clipped line: got %+v, want no change", got)
	}
	// The query-string SQLi shape is noise even on a clipped line.
	s = Signals{Rule: "SQLServer", Secret: connSQLiEsc, Ctx: connLine(connSQLiLine+"&amp;q="+pad, nil, nil)}
	if got := connAdjs(s, ClassSpecific); !reflect.DeepEqual(got, connNoiseSQL) {
		t.Errorf("clipped SQLi line: got %+v", got)
	}
}

func TestConnRobustness(t *testing.T) {
	huge := strings.Repeat("A", 1<<16)
	values := []string{
		"", " ", "\t\t", "://", "postgres://", "postgres://@", "postgres://:@", "postgres://u:p@", "postgres://u:p@[", "postgres://u:p@[::1",
		"postgres://u:p@,,,", "jdbc:", "jdbc:oracle:thin:", "jdbc:x://", "ldap://\t\t", "\tuser\tpass", "%", "%%%", "%zz%4",
		"postgres://üser:pässwörd@localhost/app", "postgres://u:p@hôst.example/app", "postgres://u:\xff\xfe@\xc3(:5432",
		"postgres://u:p@" + huge, "postgres://" + huge + "@localhost", huge, "sqlserver://%zz", "sqlserver://u:%@h",
	}
	ctxs := []*locctx.Ctx{
		nil, {}, {Kind: "binary"}, {Kind: "too_big"}, {Kind: "missing"},
		connLine("", nil, nil), connLine(huge, []string{huge}, []string{huge}),
		connLine("curl -u a:b http://[::1", nil, nil), connLine("curl -u a:b http://\xff\xfe/", nil, nil),
		connLine(`\`, []string{`\`, `\`, `\`}, []string{`\`, `\`, `\`}),
	}
	for _, rule := range []string{"URI", "Postgres", "MongoDB", "JDBC", "LDAP", "SQLServer", "curl-auth-user", "curl-auth-header"} {
		for _, v := range values {
			for _, c := range ctxs {
				_ = connAdjs(Signals{Rule: rule, Secret: v, RawV2: v, Ctx: c}, ClassSpecific)
			}
		}
	}
	mib := strings.Repeat("A", 1<<20)
	for _, rule := range []string{"Postgres", "SQLServer", "curl-auth-user"} {
		_ = connAdjs(Signals{Rule: rule, Secret: mib, RawV2: mib, Ctx: connLine(mib, []string{mib}, []string{mib})}, ClassSpecific)
	}
	if got := connAdjs(Signals{Rule: "Postgres", Secret: "postgres://user:password@localhost/" + mib}, ClassSpecific); !reflect.DeepEqual(got, connNoisePH) {
		t.Errorf("huge path: got %+v", got)
	}
	if got := connAdjs(Signals{Rule: "Postgres", Secret: "postgres://üser:pässwörd@db.acme-corp.net/app"}, ClassSpecific); got != nil {
		t.Errorf("unicode credentials: got %+v", got)
	}
}
