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

func TestReviewRegressions(t *testing.T) {
	if IsBot("Marci Lee", "marci@acme.com") || IsBot("Staci", "staci@acme.com") {
		t.Error("names ending in 'ci' are not bots")
	}
	if !IsBot("CI", "ci@acme.com") || !IsBot("x", "build@acme.com") {
		t.Error("ci@ and build@ are bots")
	}
	for in, want := range map[string]string{
		"Jane Doe - CTO":       "jane doe",
		"Jane Doe – Acme Corp": "jane doe",
		"Jane Doe at Acme":     "jane doe",
		"Mary Doe-Smith":       "mary doe-smith",
		"Conan O’Brien":        "conan o'brien",
	} {
		n, ok := ParseName(in)
		if !ok || n.Key() != want {
			t.Errorf("ParseName(%q) = %q %v, want %q", in, n.Key(), ok, want)
		}
	}
	for title, want := range map[string]string{
		"Sales Engineer": "other", "HR Administrator": "other", "Security Guard": "other",
		"Systems Administrator": "it", "Site Reliability Engineer": "devops",
	} {
		if got := RoleClass(title); got != want {
			t.Errorf("RoleClass(%q) = %s, want %s", title, got, want)
		}
	}
}

func TestRoleAndUnroutable(t *testing.T) {
	for addr, want := range map[string]bool{
		"consulting@acme.com": true, "it-support@acme.com": true, "customer.service@acme.com": true, "support+web@acme.com": true,
		"jane@acme.com": false, "jdoe@acme.com": false, "it.jane@acme.com": false,
	} {
		if IsRoleAddress(addr) != want {
			t.Errorf("IsRoleAddress(%q) = %v", addr, !want)
		}
	}
	for host, want := range map[string]bool{
		"example.com": true, "kali": true, "bcfs-macbook-pro.local": true, "corp.acme.internal": true, "pop-os.localdomain": true,
		"acme.com": false, "mail.acme.co.uk": false,
	} {
		if IsUnroutableHost(host) != want {
			t.Errorf("IsUnroutableHost(%q) = %v", host, !want)
		}
	}
}

func TestPlaceholderNames(t *testing.T) {
	for _, n := range []string{"Your Name", "  your  NAME ", "First Last", "Full Name", "Your Real Name", "Your Name Here", "First Name Last Name", `"Your Name"`} {
		if _, ok := ParseName(n); ok || !IsPlaceholderName(n) {
			t.Errorf("%q parsed as a person", n)
		}
	}
	if _, ok := ParseName("Jane Name"); !ok || IsPlaceholderName("Jane Name") {
		t.Error("a real name containing 'name' rejected")
	}
}
