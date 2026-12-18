package helpers_test

// The checks of what a verifier answers a refusal with, which the replays of the
// Signature-Agent corpus and the whole-chain tests share.

import (
	"errors"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// isExactly reports whether got is want, or wraps it, with want's text and nothing more:
// an answer that wrapped want under a text of its own would still say what want withholds.
func isExactly(got, want error) bool {
	return errors.Is(got, want) && got.Error() == want.Error()
}

// requireCoarseProofAnswer requires answer to be a delivery proof's refusal for its member
// without its cause: bad_signature_agent with PoPAcceptSignature, no cause, and the text of
// that refusal alone.
func requireCoarseProofAnswer(t *testing.T, answer error) {
	t.Helper()
	if want := (&helpers.PoPError{Reason: helpers.PoPBadSignatureAgent}).Error(); answer.Error() != want {
		t.Errorf("a proof refused for its member is answered with %q, want %q", answer, want)
	}
	_ = stack.Refused(t, answer, string(helpers.PoPBadSignatureAgent))
	var perr *helpers.PoPError
	if !errors.As(answer, &perr) || perr.Err != nil || perr.AcceptSignature != helpers.PoPAcceptSignature {
		t.Errorf("the answer %#v is not a PoPError with no cause and %s", perr, helpers.PoPAcceptSignature)
	}
}
