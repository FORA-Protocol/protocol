package harness

import (
	"strings"
	"testing"
)

// RequireGuardRefusal fails tb unless err is the SDK's SSRF guard's own refusal: a nil
// error means the client dialled or read a target the guard must refuse, and another
// error means something else refused it. With a blocked server it also requires that the
// server accepted no connection, which tells a refusal before the dial from one after it.
// Pass nil where the target is not a Blocked server.
func RequireGuardRefusal(tb testing.TB, err error, blocked *Blocked) {
	tb.Helper()
	if err == nil {
		tb.Fatalf("harness: the client reached a target the %s must refuse", guardRefusal)
	}
	if !strings.Contains(err.Error(), guardRefusal) {
		tb.Fatalf("harness: err = %v, want the %s's refusal", err, guardRefusal)
	}
	if blocked == nil {
		return
	}
	if n := blocked.Connections(); n != 0 {
		tb.Fatalf("harness: the %s refused %s after %d connections, want none", guardRefusal, blocked.Host, n)
	}
}
