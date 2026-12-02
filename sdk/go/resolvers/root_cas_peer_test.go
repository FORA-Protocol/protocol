//go:build peernet

package resolvers_test

// RootCAs on every leg this package builds a client for (trustLegs), against a peer
// whose leaf the run's test CA signed.
//
// Each leg is driven through its face by peernet.TrustLegs. With no RootCAs it
// trusts the system pool, so the TLS handshake fails against the test CA and the
// peer receives no request. With RootCAs holding the test CA it reaches the peer.
// The peer answers 404, so a face that reached it may still return an error; what is
// asserted is whether the request arrived. With RootCAs holding no certificate the
// face refuses with trust.ErrEmptyPool before any dial; the SSRFGuard leg, whose
// roots sit in its own base, is not driven that way.

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
)

func TestPeerEveryResolverLegTrustsOnlyItsRootCAs(t *testing.T) {
	peernet.TrustLegs(t, peernet.NotFound, trustLegs())
}
