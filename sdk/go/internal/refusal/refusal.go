// Package refusal holds the refusal error of the Go SDK, which helpers exports as
// RefusalError. It sits below helpers so that a package helpers is built from, the
// reader of a Signature-Agent value among them, can refuse with a reason token too.
package refusal

// Error reports why an operation refused, as a token of the shared reason vocabulary.
// helpers.RefusalError documents it.
type Error struct {
	// Reason is the token.
	Reason string
	// Err is the error the operation refused with.
	Err error
}

// Error returns Err's message unchanged, or "helpers: refused: " and the token when Err
// is nil.
func (e *Error) Error() string {
	if e.Err == nil {
		return "helpers: refused: " + e.Reason
	}
	return e.Err.Error()
}

// Unwrap returns Err.
func (e *Error) Unwrap() error { return e.Err }
