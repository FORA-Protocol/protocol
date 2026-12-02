package connect_test

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/trustlegs"
)

// WithRootCAs sits under the SSRF guard, never in its place: with it set to a pool
// that holds a certificate, every guarded leg in clientLegs still refuses a loopback
// target with the guard's refusal and opens no connection, and each home leg, built
// without the guard, dials it. With WithRootCAs holding no certificate, every leg
// refuses with trust.ErrEmptyPool and opens no connection (trustlegs.KeepGuard).
func TestEveryClientLegKeepsTheGuardUnderRootCAs(t *testing.T) {
	trustlegs.KeepGuard(t, clientLegs())
}
