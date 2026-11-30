package helpers

import "errors"

// RefusalError reports why an operation refused, as a token of the shared reason
// vocabulary (sdk/parity/reasons.json in the protocol repository). Python and
// TypeScript report the same token for the same refusal, so a conformance corpus
// records it once and every SDK's replay compares it as it is.
//
// Err is the error the operation refused with. Error and Unwrap pass it through, so
// errors.Is against a sentinel, and the message, are what they would be without the
// token. A RefusalError with no Err reads as its token.
type RefusalError struct {
	Reason string
	Err    error
}

func (e *RefusalError) Error() string {
	if e.Err == nil {
		return e.Reason
	}
	return e.Err.Error()
}

func (e *RefusalError) Unwrap() error { return e.Err }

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
