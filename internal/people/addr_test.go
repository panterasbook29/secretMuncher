package people

import (
	"strings"
	"testing"
)

func TestNormAddr(t *testing.T) {
	ok := map[string]string{
		"jane.doe@example.com":                  "jane.doe@example.com",
		"  Jane.Doe@Example.COM ":               "jane.doe@example.com",
		"<jane@example.com>":                    "jane@example.com",
		`"jane@example.com"`:                    "jane@example.com",
		"“jane@example.com”":                    "jane@example.com",
		"‘jane@example.com’,":                   "jane@example.com",
		"(jane@example.com);":                   "jane@example.com",
		"o'brien@example.com":                   "o'brien@example.com",
		"root@kali":                             "root@kali",
		"12345+BobDev@users.noreply.github.com": "12345+bobdev@users.noreply.github.com",
		"«jane@example.com»":                    "jane@example.com",
		"jane+tag@sub.example.com":              "jane+tag@sub.example.com",
	}
	for in, want := range ok {
		if got, good := NormAddr(in); !good || got != want {
			t.Errorf("NormAddr(%q) = %q, %v want %q", in, got, good, want)
		}
	}
	for _, bad := range []string{"", "jane", "@example.com", "jane@", "a@b@c", "jane doe@example.com", "jane@exa mple.com",
		"jane@.example.com", "jane@example.com.", "jane@example..com", "Jane <jane@example.com>", "jane\x00@example.com",
		"jane@example.com,john@example.com", "jane\"x@example.com", "\xff@example.com", strings.Repeat("a", 250) + "@example.com"} {
		if got, good := NormAddr(bad); good {
			t.Errorf("NormAddr(%q) accepted as %q", bad, got)
		}
	}
}

func FuzzNormAddr(f *testing.F) {
	for _, s := range []string{"jane@example.com", "<J@E.com>", "“x@y”", "a@b@c", "o'brien@example.com", "root@kali", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, ok := NormAddr(s)
		if !ok {
			return
		}
		if a != strings.ToLower(a) || strings.Count(a, "@") != 1 || strings.ContainsAny(a, " \t\r\n<>\"") {
			t.Fatalf("NormAddr(%q) = %q", s, a)
		}
		if again, ok := NormAddr(a); !ok || again != a {
			t.Fatalf("not idempotent: %q -> %q -> %q (%v)", s, a, again, ok)
		}
	})
}
