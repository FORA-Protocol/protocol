package stack

import (
	"testing"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// ClientOptions are the options of a client of the peer that signs as the fixture agent:
// the peer's trust as the SDK's trust parameter, the agent's signer, its Signature-Agent
// directory and its requester. They come before the test's own, which override them.
func ClientOptions(tb testing.TB, p *harness.Peer) []foraconnect.ClientOption {
	tb.Helper()
	agent := harness.TheAgent(tb)
	return []foraconnect.ClientOption{
		foraconnect.WithRootCAs(p.Trust),
		foraconnect.WithSigner(AgentSigner(tb)),
		foraconnect.WithSignatureAgent(agent.DirectoryURL),
		foraconnect.WithRequester(agent.Requester()),
	}
}

func options(tb testing.TB, p *harness.Peer, opts []foraconnect.ClientOption) []foraconnect.ClientOption {
	tb.Helper()
	return append(ClientOptions(tb, p), opts...)
}

// NewClient builds the SDK's Exchange client for the peer, with its trust and the
// fixture agent's identity, then opts.
func NewClient(tb testing.TB, p *harness.Peer, opts ...foraconnect.ClientOption) *foraconnect.Client {
	tb.Helper()
	return foraconnect.NewClient(p.URL, options(tb, p, opts)...)
}

// NewBrokerClient builds the SDK's Broker client for the peer.
func NewBrokerClient(tb testing.TB, p *harness.Peer, opts ...foraconnect.ClientOption) *foraconnect.BrokerClient {
	tb.Helper()
	return foraconnect.NewBrokerClient(p.URL, options(tb, p, opts)...)
}

// NewCatalogClient builds the SDK's catalog client for the peer.
func NewCatalogClient(tb testing.TB, p *harness.Peer, opts ...foraconnect.ClientOption) *foraconnect.CatalogClient {
	tb.Helper()
	return foraconnect.NewCatalogClient(p.URL, options(tb, p, opts)...)
}

// NewAdminClient builds the SDK's operator-plane client for the peer.
func NewAdminClient(tb testing.TB, p *harness.Peer, opts ...foraconnect.ClientOption) *foraconnect.AdminClient {
	tb.Helper()
	return foraconnect.NewAdminClient(p.URL, options(tb, p, opts)...)
}
