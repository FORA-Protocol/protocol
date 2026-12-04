package connect_test

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// WithRootCAs sits under the SSRF guard, never in its place: with it set to a pool
// that holds a certificate, every guarded leg in clientLegs still refuses a loopback
// target with the guard's refusal and opens no connection, and each home leg, built
// without the guard, dials it. With WithRootCAs holding no certificate, every leg
// refuses with trust.ErrEmptyPool and opens no connection (harness.KeepGuard).
func TestEveryClientLegKeepsTheGuardUnderRootCAs(t *testing.T) {
	harness.KeepGuard(t, clientLegs())
}
