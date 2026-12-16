package helpers

import "errors"

// RefusalError reports why an operation refused, as a reason token. Most tokens are
// of the shared reason vocabulary (sdk/parity/reasons.json in the protocol
// repository): Python and TypeScript report the same token for the same refusal, so a
// conformance corpus records it once and every SDK's replay compares it as it is. The
// profile 1.1 entitlement helpers and the connect package's entitlement client and
// Renewer exist only in Go, so their tokens, the CheckReason values and the connect
// package's signing_fault, enroll_uri_off_origin and entitlement_keys_required, are
// the Go SDK's own: no other SDK reports these refusals, and no shared corpus records
// them.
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
func refusedFor[T URLFailure | PoPFailure | CheckReason](reason T, err error) error {
	return &RefusalError{Reason: string(reason), Err: err}
}
