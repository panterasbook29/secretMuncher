package scan

import "testing"

func TestParseGitleaks(t *testing.T) {
	b := []byte(`[{"RuleID":"github-pat","Secret":"ghp_x","Match":"TOKEN=ghp_x","File":"a.env","Commit":"abc","Author":"Jane","Email":"Jane@Acme.com","Date":"2024-01-01T00:00:00Z","StartLine":2},
	{"RuleID":"generic","Secret":"  ","File":"b"}]`)
	fs, err := ParseGitleaks(b)
	if err != nil || len(fs) != 1 {
		t.Fatalf("%v %+v", err, fs)
	}
	if f := fs[0]; f.Rule != "github-pat" || f.Email != "jane@acme.com" || f.Line != 2 || f.Scanner != "gitleaks" {
		t.Errorf("%+v", f)
	}
	if fs, err := ParseGitleaks(nil); err != nil || fs != nil {
		t.Error("empty report")
	}
	fs, _ = ParseGitleaks([]byte(`[{"RuleID":"hashicorp-tf-password","Secret":"\"q7m-Zp2\"","File":"main.tf"},
	{"RuleID":"hashicorp-tf-password","Secret":"\"\"","File":"main.tf"},{"RuleID":"generic-api-key","Secret":"\"kept\"","File":"a"}]`))
	if len(fs) != 2 || fs[0].Secret != "q7m-Zp2" || fs[1].Secret != `"kept"` {
		t.Errorf("HCL quotes: %+v", fs)
	}
}

func TestParseTrufflehog(t *testing.T) {
	b := []byte(`{"level":"info","msg":"running source"}
{"SourceMetadata":{"Data":{"Git":{"commit":"abc","file":"a.env","email":"Jane Doe <Jane@acme.com>","repository":"file:///x","timestamp":"2024-01-01 00:00:00 +0000","line":2}}},"DetectorName":"Github","Verified":false,"Raw":"ghp_x"}
{"SourceMetadata":{},"DetectorName":"","Raw":""}
`)
	fs, err := ParseTrufflehog(b)
	if err != nil || len(fs) != 1 {
		t.Fatalf("%v %+v", err, fs)
	}
	if f := fs[0]; f.Rule != "Github" || f.Author != "Jane Doe" || f.Email != "jane@acme.com" || f.Line != 2 || f.Secret != "ghp_x" {
		t.Errorf("%+v", f)
	}
}

func TestHashRedact(t *testing.T) {
	if Hash(" a ") != Hash("a") {
		t.Error("hash should ignore surrounding space")
	}
	if r := Redact("ghp_abcdefghijkl"); r != "ghp_…(16 chars)" {
		t.Errorf("redact = %q", r)
	}
	if Redact("short") != "*****" {
		t.Error("short secrets are fully masked")
	}
}

func TestSafeAuthor(t *testing.T) {
	for in, want := range map[string]bool{
		"jane.doe@acme.com": true, "O'Brien@acme.com": true, "-x@acme.com": false,
		"a --output=/tmp/x@acme.com": false, "jane@": false,
	} {
		if reSafeAuthor.MatchString(in) != want {
			t.Errorf("reSafeAuthor(%q) = %v", in, !want)
		}
	}
}
