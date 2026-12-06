package stack

import (
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// guardRefusal is what every refusal of the SDK's SSRF guard names, at the dial
// (resolvers.SSRFGuard) and at the scheme check over it (resolvers.NewGuardedTransport).
const guardRefusal = "SSRF guard"

// RequireGuardRefusal fails tb unless err is the SDK's SSRF guard's own refusal for
// reason: a refusal with that reason token (helpers.RefusalReason) whose message names
// the guard. A nil error means the client dialled or read a target the guard must
// refuse, and another error or token means something else refused it. With a blocked
// server it also requires that the server accepted no connection, which tells a refusal
// before the dial from one after it. Pass nil where the target is not a Blocked server.
func RequireGuardRefusal(tb testing.TB, err error, blocked *harness.Blocked, reason string) {
	tb.Helper()
	_ = Refused(tb, err, reason) // fails tb itself
	if !strings.Contains(err.Error(), guardRefusal) {
		tb.Fatalf("stack: err = %v, want the %s's refusal", err, guardRefusal)
	}
	if blocked == nil {
		return
	}
	if n := blocked.Connections(); n != 0 {
		tb.Fatalf("stack: the %s refused %s after %d connections, want none", guardRefusal, blocked.Host, n)
	}
}
