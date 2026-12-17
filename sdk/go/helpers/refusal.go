package helpers

import (
	"errors"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/refusal"
)

// RefusalError reports why an operation refused, as a token of the shared reason
// vocabulary (sdk/parity/reasons.json in the protocol repository). Python and
// TypeScript report the same token for the same refusal, so a conformance corpus
// records it once and every SDK's replay compares it as it is.
//
// Its fields are Reason, the token, and Err, the error the operation refused with.
// Unwrap returns Err, and Error returns Err's message unchanged, or "helpers: refused: "
// and the token when Err is nil. It is the refusal type of an internal package, so that
// the packages helpers is built from refuse with the same type.
type RefusalError = refusal.Error

// RefusalReason returns the reason token of the first *RefusalError in err's chain, or
// "" when err is nil or carries none. It reads only the SDK's own refusal tokens; a
// client error's ReasonOf method answers in its own vocabulary, the peer's token or the
// failure class, and does not consult this one.
func RefusalReason(err error) string {
	var r *RefusalError
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

// refusedFor wraps err as a refusal for reason, a token of one of the typed sets.
func refusedFor[T URLFailure | PoPFailure](reason T, err error) error {
	return &RefusalError{Reason: string(reason), Err: err}
}
