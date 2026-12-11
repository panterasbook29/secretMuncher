package collectors

import (
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/store"
)

// A key rescued from a Kingfisher finding keeps the rule id that decides its
// scanner family. Nothing else of the source finding's extra is copied.
func TestRescuedExtra(t *testing.T) {
	for _, c := range []struct{ extra, want string }{
		{``, `{"rescued_from":"7"}`},
		{`not json`, `{"rescued_from":"7"}`},
		{`{"decoder":"BASE64"}`, `{"rescued_from":"7"}`},
		{`{"kf_rule":"kingfisher.pem.1","kf_validated":"x"}`, `{"kf_rule":"kingfisher.pem.1","rescued_from":"7"}`},
	} {
		if got := rescuedExtra(store.Finding{ID: 7, Extra: c.extra}); got != c.want {
			t.Errorf("rescuedExtra(%q) = %s, want %s", c.extra, got, c.want)
		}
	}
}
