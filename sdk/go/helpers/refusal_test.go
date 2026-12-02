package helpers_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// TestRefusalReason_ReadsTheFirstRefusalInTheChain requires RefusalReason to read the
// token of the first RefusalError in a chain, however deep.
func TestRefusalReason_ReadsTheFirstRefusalInTheChain(t *testing.T) {
	inner := &helpers.RefusalError{Reason: "scheme_refused", Err: errors.New("refused")}
	outer := fmt.Errorf("read: %w", &helpers.RefusalError{Reason: "address_refused", Err: inner})
	if got := helpers.RefusalReason(fmt.Errorf("face: %w", outer)); got != "address_refused" {
		t.Errorf("RefusalReason = %q, want the first token in the chain, address_refused", got)
	}
}

// TestRefusalError_WithoutAnErrorNamesItsToken requires a RefusalError built with no
// Err to report its token as its message instead of failing.
func TestRefusalError_WithoutAnErrorNamesItsToken(t *testing.T) {
	err := &helpers.RefusalError{Reason: "expired"}
	if got, want := err.Error(), "helpers: refused: expired"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if got := helpers.RefusalReason(err); got != "expired" {
		t.Errorf("RefusalReason = %q, want expired", got)
	}
}

// TestRefusalReason_IsEmptyForNoRefusal requires RefusalReason to report no token for a
// nil error, for an error that is not a refusal, and for a wrapped one either.
func TestRefusalReason_IsEmptyForNoRefusal(t *testing.T) {
	plain := errors.New("not a refusal")
	for _, err := range []error{nil, plain, errors.Join(plain, errors.New("still not"))} {
		if got := helpers.RefusalReason(err); got != "" {
			t.Errorf("RefusalReason(%v) = %q, want empty", err, got)
		}
	}
}
