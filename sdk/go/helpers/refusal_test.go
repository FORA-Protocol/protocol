package helpers_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// RefusalReason reads the token of the first RefusalError in a chain, however deep, and
// answers "" for an error that carries none.
func TestRefusalReasonReadsTheFirstRefusalInTheChain(t *testing.T) {
	inner := &helpers.RefusalError{Reason: "scheme_refused", Err: errors.New("refused")}
	outer := fmt.Errorf("read: %w", &helpers.RefusalError{Reason: "address_refused", Err: inner})
	if got := helpers.RefusalReason(fmt.Errorf("face: %w", outer)); got != "address_refused" {
		t.Errorf("RefusalReason = %q, want the first token in the chain, address_refused", got)
	}
	if got := helpers.RefusalReason(errors.New("plain")); got != "" {
		t.Errorf("RefusalReason of an error with no refusal = %q, want \"\"", got)
	}
	if got := helpers.RefusalReason(nil); got != "" {
		t.Errorf("RefusalReason(nil) = %q, want \"\"", got)
	}
}

// Every field of RefusalError is exported, so a caller can build one with no Err; it then
// reads as its token rather than panicking when it is printed.
func TestRefusalErrorWithNoErrReadsAsItsToken(t *testing.T) {
	err := &helpers.RefusalError{Reason: "port_refused"}
	if got := err.Error(); got != "port_refused" {
		t.Errorf("Error() = %q, want the token", got)
	}
	if errors.Unwrap(err) != nil {
		t.Error("Unwrap() of a RefusalError with no Err must be nil")
	}
}
