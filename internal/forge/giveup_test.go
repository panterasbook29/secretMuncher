package forge

import (
	"errors"
	"fmt"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
)

// A give-up from fetch.Client carries a typed status. It must be read from the
// error chain, not from the text.
func TestTransportErrorTypedGiveUp(t *testing.T) {
	err := transportError("/api/v4/groups", fmt.Errorf("%w: %w", fetch.ErrGiveUp, &fetch.HTTPError{Status: 429, URL: "https://x/y"}))
	var e *Error
	if !errors.As(err, &e) || e.Status != 429 || !errors.Is(err, ErrRateLimited) {
		t.Fatalf("want a 429 rate-limit error, got %#v", err)
	}
	err = transportError("/p", fmt.Errorf("%w: %w", fetch.ErrGiveUp, &fetch.HTTPError{Status: 503, URL: "https://x/y"}))
	if !errors.As(err, &e) || e.Status != 503 || errors.Is(err, ErrRateLimited) {
		t.Fatalf("want a plain 503 error, got %#v", err)
	}
}
