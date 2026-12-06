package connectserver_test

// The Catalog service that records what reached it, mounted behind the SDK's handler.

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// catalogEcho is a minimal CatalogServiceHandler that, like a real Exchange, refuses
// a caller the seam did not prove and otherwise counts the pushes it applied.
type catalogEcho struct {
	forav1connect.UnimplementedCatalogServiceHandler
	mu      sync.Mutex
	hits    int
	callers []string
}

func (c *catalogEcho) PushResources(
	ctx context.Context, req *connectrpc.Request[forav1.PushResourcesRequest],
) (*connectrpc.Response[forav1.PushResourcesResponse], error) {
	sig := helpers.FromContext(ctx)
	if sig == nil {
		return nil, connectrpc.NewError(connectrpc.CodeUnauthenticated, errors.New("origin: unverified caller"))
	}
	c.mu.Lock()
	c.hits++
	c.callers = append(c.callers, sig.KeyID)
	c.mu.Unlock()
	return connectrpc.NewResponse(&forav1.PushResourcesResponse{
		Ver: helpers.ProtocolVersion, Accepted: int32(len(req.Msg.GetEntries())),
	}), nil
}

func (c *catalogEcho) snapshot() (int, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, append([]string(nil), c.callers...)
}

func mountCatalog(
	t *testing.T,
	origin forav1connect.CatalogServiceHandler,
	opts ...foraserver.ServerOption,
) *harness.Peer {
	t.Helper()
	path, h := foraserver.NewCatalogServiceHandler(origin, append([]foraserver.ServerOption{
		foraserver.WithReplayStore(newCountingReplayStore()),
	}, opts...)...)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	return harness.NewPeer(t, harness.Serving(mux))
}

func validPush() *forav1.PushResourcesRequest {
	return &forav1.PushResourcesRequest{
		Exchange: vectorio.ExchangeHost, TenantId: "tenant-1",
		Entries: []*forav1.ResourceEntry{{Domain: "publisher.test", Path: "/x", Terms: []*forav1.LicenseTerm{{
			Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
			Pricing:   &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "0"},
		}}}},
	}
}

// catalogClient is a client that signs with f's key, followed by clientOpts, for a
// catalog server answered by origin that verifies with f's resolver and a counting
// replay store, followed by serverOpts.
func (f serverFixture) catalogClient(
	t *testing.T, origin *catalogEcho, serverOpts []foraserver.ServerOption, clientOpts ...foraconnect.ClientOption,
) *foraconnect.CatalogClient {
	t.Helper()
	srv := mountCatalog(t, origin, append([]foraserver.ServerOption{
		foraserver.WithKeyResolver(f.resolver), foraserver.WithReplayStore(newCountingReplayStore()),
	}, serverOpts...)...)
	return foraconnect.NewCatalogClient(srv.URL, f.clientOptions(srv, clientOpts...)...)
}
