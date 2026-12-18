// Package stack is the part of the Go test harness that builds on the SDK: the clients
// a test calls, the signers over the harness's keys, the Exchange and origin peers and
// the refusal check. It is a package of its own because package harness imports no SDK
// package, so that a test inside any SDK package (helpers, resolvers, connect) can import
// harness without an import cycle. A test outside those packages imports both.
package stack

import (
	"errors"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// Refused fails tb unless err is a refusal of the SDK with the reason token reason
// (sdk/parity/reasons.json), and returns the refusal. A refusal for another reason
// fails: the check is the reason, not only that something was refused. When reason is
// the token of a Signature-Agent rule, err must also carry that rule's exported error,
// and match no other of those errors that it does not wrap (SignatureAgentErrors): a
// caller that matches the errors with errors.Is sees the refusals a caller that compares
// the token sees.
func Refused(tb testing.TB, err error, reason string) *helpers.RefusalError {
	tb.Helper()
	if err == nil {
		tb.Fatalf("stack: no error, want a refusal for %q", reason)
	}
	got := helpers.RefusalReason(err)
	if got != reason {
		tb.Fatalf("stack: refused for %q, want %q (error: %v)", got, reason, err)
	}
	var refusal *helpers.RefusalError
	if !errors.As(err, &refusal) {
		tb.Fatalf("stack: reason %q came from no *helpers.RefusalError: %v", got, err)
	}
	requireSignatureAgentError(tb, err, reason)
	return refusal
}

// SignatureAgentErrors returns the exported error of each Signature-Agent rule under the
// reason token it carries, read from the error itself (helpers.RefusalReason), so no
// token is written here. It builds the map on each call.
func SignatureAgentErrors() map[string]error {
	out := map[string]error{}
	for _, e := range []error{
		helpers.ErrSignatureAgentForm, helpers.ErrSignatureAgentIgnored, helpers.ErrSignatureAgentNotOrigin,
		helpers.ErrSignatureAgentNotKeyDirectory, helpers.ErrSignatureAgentRequired,
	} {
		out[helpers.RefusalReason(e)] = e
	}
	return out
}

// requireSignatureAgentError fails tb unless err, refused for reason, matches the
// exported error of reason's Signature-Agent rule, when reason is one, and matches each
// other such error exactly when that error does: an ignored member's error wraps the
// error of a form the profile refuses, so a refusal of it matches both.
func requireSignatureAgentError(tb testing.TB, err error, reason string) {
	tb.Helper()
	errs := SignatureAgentErrors()
	want, ok := errs[reason]
	if !ok {
		return
	}
	if !errors.Is(err, want) {
		tb.Fatalf("stack: refused for %q without that rule's error %v: %v", reason, want, err)
	}
	for token, other := range errs {
		if errors.Is(err, other) != errors.Is(want, other) {
			tb.Fatalf("stack: a refusal for %q matches the error of %q as %v does not: %v", reason, token, want, err)
		}
	}
}
