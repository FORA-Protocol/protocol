package resolvers_test

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/trustlegs"
)

// RootCAs sits under the SSRF guard, never in its place: with it set to a pool that
// holds a certificate, every guarded leg in trustLegs still refuses a loopback target
// with the guard's refusal and opens no connection, and the WellKnownKeyResolver,
// built without the guard, dials it. With RootCAs holding no certificate, every leg
// but the SSRFGuard one, whose roots sit in its own base, refuses with
// trust.ErrEmptyPool and opens no connection (trustlegs.KeepGuard).
func TestEveryResolverLegKeepsTheGuardUnderRootCAs(t *testing.T) {
	trustlegs.KeepGuard(t, trustLegs())
}
