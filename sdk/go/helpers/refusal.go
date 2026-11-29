package helpers

import "errors"

// RefusalError reports why VerifyURLEd25519 or VerifyAgentBinding refused, as a
// reason token; errors.As finds it in the chain of either.
//
// Err is the error the operation refused with: a sentinel such as ErrURLExpired, or
// a *PoPError. Unwrap returns it, so errors.Is still matches the sentinel and
// errors.As still finds the *PoPError, and Error returns its message unchanged.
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

// ReasonOf returns the reason token of the first *RefusalError in err's chain, or ""
// when err is nil or carries none.
func ReasonOf(err error) string {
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
