package helpers

import "errors"

// RefusalError reports why VerifyURLEd25519, VerifyAgentBinding or a local refusal of
// the connect purchase verbs refused, as a reason token; errors.As finds it in the
// chain of each.
//
// Err is the error the operation refused with. Unwrap returns it, and Error returns its
// message unchanged.
type RefusalError struct {
	Reason string
	Err    error
}

func (e *RefusalError) Error() string {
	if e.Err == nil {
		return "helpers: refused: " + e.Reason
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

// refusedFor wraps err as a refusal for reason, a token of one of the typed sets.
func refusedFor[T URLFailure | PoPFailure](reason T, err error) error {
	return &RefusalError{Reason: string(reason), Err: err}
}
