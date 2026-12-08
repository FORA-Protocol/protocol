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
// fails: the check is the reason, not only that something was refused.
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
	return refusal
}
