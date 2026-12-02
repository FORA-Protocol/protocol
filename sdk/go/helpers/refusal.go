package helpers

// RefusalError is a refusal that names its reason with a token from the
// conformance vocabulary (sdk/parity/reasons.json). Python's RefusalError and
// TypeScript's RefusalError carry the same token, so a test or a corpus replay
// compares the reason by its token in every language.
//
// It wraps the error that states the refusal in words. Error returns that error's
// text, and Unwrap returns it, so a sentinel the refusal wraps still matches with
// errors.Is. A caller reads the token with errors.As.
type RefusalError struct {
	// Reason is the vocabulary token, for example "no_offer".
	Reason string
	// Err states the refusal.
	Err error
}

// Error returns the text of the error that states the refusal, or the bare token
// when there is none.
func (e *RefusalError) Error() string {
	if e.Err == nil {
		return "refused: " + e.Reason
	}
	return e.Err.Error()
}

// Unwrap returns the error that states the refusal.
func (e *RefusalError) Unwrap() error { return e.Err }
