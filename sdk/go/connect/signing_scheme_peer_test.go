package connect_test

// Every leg that signs is https alone. The address of the home Exchange, the Broker, a
// catalog and the operator plane is the operator's, so no address guard applies to it,
// but a signature never goes out over plaintext: not on a client the SDK builds, and not
// on one the caller supplies.

import (
	"context"
	"testing"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

func TestEverySigningLegRefusesAPlaintextHomeAddress(t *testing.T) {
	sig := newSigningFixture(t)
	for _, face := range homeFaces() {
		for _, supplied := range []bool{false, true} {
			name := face.name + ", built client"
			if supplied {
				name = face.name + ", supplied client"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				requirePlaintextRefused(t, sig, face, supplied)
			})
		}
	}
}

// requirePlaintextRefused calls face at a plaintext address, on a client the SDK builds or
// one the caller supplies, and requires the refusal before anything is dialled.
func requirePlaintextRefused(t *testing.T, sig signingFixture, face rpcFace, supplied bool) {
	t.Helper()
	peer := harness.NewPeer(t)
	opts := sig.agentOptions(foraconnect.WithRootCAs(peer.Trust))
	if supplied {
		opts = append(opts, foraconnect.WithHTTPClient(harness.OwnClient(t, peer.Target)))
	}

	err := face.call(context.Background(), "http://"+peer.Host, opts...)

	wantCallError(t, err, foraconnect.CallUnreachable)
	if got := helpers.RefusalReason(err); got != "scheme_refused" {
		t.Fatalf("err = %v (reason %q), want scheme_refused", err, got)
	}
	if n := peer.Connections(); n != 0 {
		t.Fatalf("the plaintext address was dialled (%d connections)", n)
	}
}
