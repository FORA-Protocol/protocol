package connect_test

// The signed clients and the catalog peer the connect_test package's files share. They
// sit in a file that declares no test (ADR-003 rule 5).

import (
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// signedOptions are the options of a client that trusts the peer p and signs with f's key
// as the Signature-Agent directory agent, then extra.
func (f signingFixture) signedOptions(
	p *harness.Peer, agent string, extra ...foraconnect.ClientOption,
) []foraconnect.ClientOption {
	return append([]foraconnect.ClientOption{
		foraconnect.WithRootCAs(p.Trust),
		foraconnect.WithSigner(f.signer),
		foraconnect.WithSignatureAgent(agent),
	}, extra...)
}

// serveCatalog serves svc as a catalog peer that verifies requests with sig.
func serveCatalog(t *testing.T, sig signingFixture, svc forav1connect.CatalogServiceHandler) *harness.Peer {
	t.Helper()
	path, h := foraserver.NewCatalogServiceHandler(svc, foraserver.WithKeyResolver(sig.resolver),
		foraserver.WithReplayStore(harness.NewReplayStore()))
	mux := http.NewServeMux()
	mux.Handle(path, h)
	return harness.NewPeer(t, harness.Serving(mux))
}

// signedCatalogClient is a catalog client of a peer serving svc, trusting it and signing as the
// test directory with sig's key.
func signedCatalogClient(
	t *testing.T, sig signingFixture, svc forav1connect.CatalogServiceHandler,
) *foraconnect.CatalogClient {
	t.Helper()
	return catalogClientOf(serveCatalog(t, sig, svc), sig)
}

// catalogClientOf is a catalog client of the peer srv, trusting it and signing as the
// test directory with sig's key, then extra.
func catalogClientOf(
	srv *harness.Peer, sig signingFixture, extra ...foraconnect.ClientOption,
) *foraconnect.CatalogClient {
	return foraconnect.NewCatalogClient(srv.URL, sig.signedOptions(srv, harness.AgentDirectory, extra...)...)
}
