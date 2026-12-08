package people

import "testing"

func TestParseName(t *testing.T) {
	ok := map[string][2]string{
		"Jane Doe":                {"jane", "doe"},
		"Dr. José A. Müller-Ruiz": {"jose", "muller-ruiz"},
		"Jane Doe, CISSP":         {"jane", "doe"},
		"John (Johnny) Smith":     {"john", "smith"},
	}
	for in, want := range ok {
		n, good := ParseName(in)
		if !good || n.First != want[0] || n.Last != want[1] {
			t.Errorf("ParseName(%q) = %+v,%v", in, n, good)
		}
	}
	for _, in := range []string{"jdoe", "build-bot", "user123 x", "J D", ""} {
		if n, good := ParseName(in); good {
			t.Errorf("ParseName(%q) should fail, got %+v", in, n)
		}
	}
}

func TestInferFormat(t *testing.T) {
	samples := map[string]Name{
		"jane.doe":     {First: "jane", Last: "doe"},
		"john.smith":   {First: "john", Last: "smith"},
		"ann.lee":      {First: "ann", Last: "lee"},
		"bwayne":       {First: "bruce", Last: "wayne"},
		"random.alias": {First: "kim", Last: "park"},
	}
	v := InferFormat(samples)
	if len(v) == 0 || v[0].Pattern != "{first}.{last}" || v[0].Count != 3 {
		t.Fatalf("InferFormat = %+v", v)
	}
	if Local("{f}{last}", Name{First: "jane", Last: "o'neil"}) != "joneil" {
		t.Error("Local should strip punctuation")
	}
}

func TestRoleAndBots(t *testing.T) {
	cases := map[string]string{
		"Senior Site Reliability Engineer": "devops",
		"Staff Software Engineer":          "engineering",
		"Penetration Tester":               "security",
		"Data Scientist":                   "data",
		"IT Systems Administrator":         "it",
		"Account Executive":                "other",
	}
	for title, want := range cases {
		if got := RoleClass(title); got != want {
			t.Errorf("RoleClass(%q) = %q want %q", title, got, want)
		}
	}
	if !IsBot("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com") || IsBot("Jane Doe", "jane@acme.com") {
		t.Error("IsBot")
	}
	if l, ok := NoreplyLogin("1234567+JDoe@users.noreply.github.com"); !ok || l != "jdoe" {
		t.Error("NoreplyLogin")
	}
}
