package helpers_test

import (
	"errors"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// A RefusalError states its refusal through the error it wraps, which errors.Is
// still reaches; one built without that error still renders, as its token.
func TestRefusalError_RendersAndUnwraps(t *testing.T) {
	wrapped := &helpers.RefusalError{Reason: "unnamed_requester", Err: helpers.ErrAcceptanceRequesterEmpty}
	reaches := errors.Is(wrapped, helpers.ErrAcceptanceRequesterEmpty)
	if !reaches || wrapped.Error() != helpers.ErrAcceptanceRequesterEmpty.Error() {
		t.Errorf("wrapped refusal = %q, want the wrapped error's text and errors.Is to reach it", wrapped.Error())
	}
	if got := (&helpers.RefusalError{Reason: "no_offer"}).Error(); got != "refused: no_offer" {
		t.Errorf("Error() of a refusal with no wrapped error = %q, want %q", got, "refused: no_offer")
	}
}
