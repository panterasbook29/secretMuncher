package report

import (
	"reflect"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/locctx"
)

func kfSig(rule, secret, line string) Signals {
	return Signals{Rule: rule, Scanner: "kingfisher", Secret: secret, File: "src/app.config", Scope: "company",
		Ctx: &locctx.Ctx{Line: line}}
}

const (
	kfUnquoted = connKFRulePrefix + "unquoted"
	kfDouble   = connKFRulePrefix + "double-quoted"
	kfBraced   = connKFRulePrefix + "odbc-braced"
	kfJDBC     = connKFRulePrefix + "jdbc-query"
)

// TestConnKFAdjs: Kingfisher's connection-string passwords go through R13,
// with the host and user taken from the line.
func TestConnKFAdjs(t *testing.T) {
	noise := []Adj{{Reason: "placeholder connection string", Outcome: OutcomeNoise}}
	ph := []Adj{{Points: -4, Reason: "placeholder host or credentials", Placeholder: true}}
	fake := []Adj{{Reason: "self-declared fake credentials", Outcome: OutcomeNoise}}
	cases := []struct {
		name string
		sig  Signals
		want []Adj
	}{
		{"loopback host, weak password", kfSig(kfUnquoted, "changeme", `Server=localhost;Database=app;User Id=sa;Password=changeme;`), noise},
		{"localdb instance, weak password", kfSig(kfUnquoted, "password", `Data Source=(localdb)\MSSQLLocalDB;Initial Catalog=x;Password=password;`), noise},
		{"dot host, weak password", kfSig(kfUnquoted, "test", `Server=.;Database=app;Pwd=test;`), noise},
		{"reserved host, real-looking password", kfSig(kfDouble, "Zk8vQ2pLx9qT", `"Server=tcp:db.example.com,1433;Database=app;User ID=svc;Password="Zk8vQ2pLx9qT";"`), ph},
		{"braced password, reserved host", kfSig(kfBraced, "Zk8v}}Q2pL", `Driver={ODBC Driver 18};Server=sql.example.org;Pwd={Zk8v}}Q2pL};`), ph},
		{"self-declared fake user and password", kfSig(kfUnquoted, "dummypass", `Server=sql01.corp.test;User Id=fakeuser;Password=dummypass;`), fake},
		{"real host and password", kfSig(kfUnquoted, "Zk8vQ2pLx9qT", `Server=sql01.acme-corp.net;Database=app;User Id=svc;Password=Zk8vQ2pLx9qT;`), nil},
		{"jdbc loopback, weak password", kfSig(kfJDBC, "password", `url: jdbc:postgresql://localhost:5432/app?user=postgres&password=password`), noise},
		{"jdbc sqlserver reserved host", kfSig(kfUnquoted, "Zk8vQ2pLx9qT", `jdbc:sqlserver://db.example.com:1433;databaseName=app;user=svc;password=Zk8vQ2pLx9qT;`), ph},
		{"jdbc real host", kfSig(kfJDBC, "Zk8vQ2pLx9qT", `jdbc:mysql://db1.acme-corp.net:3306/app?user=svc&password=Zk8vQ2pLx9qT`), nil},
		{"second string on the line is the real one", kfSig(kfUnquoted, "Zk8vQ2pLx9qT", `a="Server=localhost;Password=changeme;" b="Server=sql01.acme-corp.net;Password=Zk8vQ2pLx9qT;"`), nil},
		{"no context: no change", Signals{Rule: kfUnquoted, Scanner: "kingfisher", Secret: "changeme"}, nil},
		{"no server key on the line: no change", kfSig(kfUnquoted, "changeme", `Password=changeme;`), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := connAdjs(c.sig, ClassSpecific); !reflect.DeepEqual(got, c.want) {
				t.Errorf("connAdjs = %+v, want %+v", got, c.want)
			}
		})
	}
}

// TestConnKFRank: a placeholder connection string from Kingfisher is noise
// instead of a specific +3 hit.
func TestConnKFRank(t *testing.T) {
	r := Rank(kfSig(kfUnquoted, "changeme", `Server=localhost;Database=app;User Id=sa;Password=changeme;`))
	if r.Outcome != OutcomeNoise {
		t.Fatalf("outcome %q (%v), want noise", r.Outcome, r.Reasons)
	}
	r = Rank(kfSig(kfUnquoted, "Zk8vQ2pLx9qT", `Server=sql01.acme-corp.net;User Id=svc;Password=Zk8vQ2pLx9qT;`))
	if r.Outcome != "" || r.Class != ClassSpecific {
		t.Fatalf("real connection string: outcome %q class %s, want kept as specific", r.Outcome, r.Class)
	}
}

func TestConnKFHost(t *testing.T) {
	for in, want := range map[string]string{
		"tcp:db.acme.test,1433":   "db.acme.test",
		`SQL01\SQLEXPRESS`:        "SQL01",
		"db.acme.test:5432":       "db.acme.test",
		"[2001:db8::1]:1433":      "2001:db8::1",
		"(local)":                 "localhost",
		"  host.acme.test  ":      "host.acme.test",
		"2001:db8::1":             "2001:db8::1",
		"np:\\\\.\\pipe\\sql\\qq": "",
	} {
		if got := connKFHost(in); got != want {
			t.Errorf("connKFHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// FuzzConnKFParse: any line and password parse without a panic, and a
// parsed result always names a host.
func FuzzConnKFParse(f *testing.F) {
	f.Add(`Server=localhost;Database=app;User Id=sa;Password=changeme;`, "changeme")
	f.Add(`jdbc:sqlserver://db.example.com:1433;user=svc;password=Zk8v;`, "Zk8v")
	f.Add(`Driver={x};Server=[::1],1433;Pwd={a}}b};`, "a}}b")
	f.Add(`jdbc:postgresql://h/app?password=x`, "")
	f.Fuzz(func(t *testing.T, line, pass string) {
		c, ok := connKFParse(line, pass)
		if ok && len(c.hosts) == 0 {
			t.Fatalf("parsed %q with no host", line)
		}
		_ = connKFAdjs(Signals{Rule: kfUnquoted, Secret: pass, Ctx: &locctx.Ctx{Line: line}})
	})
}
