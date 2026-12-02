//go:build peernet

package connect_test

// WithRootCAs on every leg the clients build themselves (clientLegs), against a peer
// whose leaf the run's test CA signed.
//
// Each leg is driven through the client's public verbs by peernet.TrustLegs.
// Without WithRootCAs it trusts the system pool, so the TLS handshake fails against
// the test CA and the peer receives no request. With WithRootCAs holding the test CA
// it reaches the peer. The peer serves an Exchange manifest naming itself and
// answers anything else 404; what is asserted is whether the request arrived. The
// case of WithRootCAs holding no certificate needs no peer, so
// TestEveryClientLegKeepsTheGuardUnderRootCAs drives it in process.

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
)

func TestPeerEveryClientLegTrustsOnlyItsRootCAs(t *testing.T) {
	peernet.TrustLegs(t, selfAdvertisingPeer, clientLegs())
}

// selfAdvertisingPeer serves an Exchange manifest naming the peer itself and answers
// anything else 404.
func selfAdvertisingPeer(peer *peernet.Peer) http.Handler {
	var hits atomic.Int64
	return selfAdvertising(func() string { return peer.URL }, http.NotFoundHandler(), nil, &hits)
}
