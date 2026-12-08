package github

import "testing"

func TestBucketFor(t *testing.T) {
	for in, want := range map[string]string{
		"/search/code?q=x": "code_search",
		"https://api.github.com/search/code?q=x&page=2":    "code_search",
		"https://api.github.com/search/commits?q=x&page=3": "search",
		"/search/users?q=x":                             "search",
		"https://api.github.com/orgs/acme/repos?page=2": "core",
	} {
		if got := bucketFor(in); got != want {
			t.Errorf("bucketFor(%q) = %s, want %s", in, got, want)
		}
	}
}
