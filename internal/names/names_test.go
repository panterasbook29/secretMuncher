package names

import "testing"

func TestCompanyVariants(t *testing.T) {
	vs := CompanyVariants("Acme Widgets, Inc.", []string{"www.acme-widgets.co.uk", "acmewidgets.com"})
	got := map[string]Variant{}
	for _, v := range vs {
		got[v.Value] = v
	}
	for _, want := range []string{"acme widgets", "acmewidgets", "acme-widgets"} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing variant %q in %+v", want, vs)
		}
	}
	if _, ok := got["inc"]; ok {
		t.Error("legal suffix leaked into variants")
	}
	if !got["acmewidgets"].Slug || got["acme widgets"].Slug {
		t.Error("slug flags wrong")
	}
}

func TestWeakAndAcronym(t *testing.T) {
	vs := CompanyVariants("International Business Machines Corporation", nil)
	var acr *Variant
	for i := range vs {
		if vs[i].Source == "acronym" {
			acr = &vs[i]
		}
	}
	if acr == nil || acr.Value != "ibm" || !acr.Weak {
		t.Fatalf("acronym = %+v", acr)
	}
	if last := vs[len(vs)-1]; !last.Weak {
		t.Error("weak variants should sort last")
	}
}

func TestDomains(t *testing.T) {
	cases := map[string][2]string{
		"https://www.acme.co.uk/about": {"acme.co.uk", "acme"},
		"jane.doe@mail.acme.com":       {"acme.com", "acme"},
		"ACME.COM:8443":                {"acme.com", "acme"},
	}
	for in, want := range cases {
		if r := Registrable(in); r != want[0] {
			t.Errorf("Registrable(%q) = %q, want %q", in, r, want[0])
		}
		if l := DomainLabel(in); l != want[1] {
			t.Errorf("DomainLabel(%q) = %q, want %q", in, l, want[1])
		}
	}
}

func TestSimilar(t *testing.T) {
	if e, _ := Similar("ACME Widgets Inc", "Acme Widgets"); !e {
		t.Error("expected exact")
	}
	if e, p := Similar("Acme Widgets Labs", "Acme Widgets"); e || !p {
		t.Error("expected partial")
	}
	if _, p := Similar("Acme Rockets", "Acme Widgets"); p {
		t.Error("unexpected partial")
	}
	if Fold("José Müller") != "jose muller" {
		t.Error("fold")
	}
}

func TestSimilarWholeWords(t *testing.T) {
	if _, p := Similar("pacmeister", "Acme"); p {
		t.Error("short company word must match a whole word")
	}
	if _, p := Similar("Acme Labs", "Acme"); !p {
		t.Error("whole word should match")
	}
}
