package connectserver_test

// The CatalogService handler binding: the exchange-operator role's starting point
// for the publisher-facing RPCs. It must compose the same request-id · verify ·
// validate · error-detail stack as the Exchange and Broker bindings — an unsigned
// push never reaches the origin, a signed one arrives with the proven signature in
// context, and a malformed entry is refused by the validate interceptor before the
// origin sees it.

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
	path, h := foraserver.NewCatalogServiceHandler(origin, opts...)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	return harness.NewPeer(t, harness.Serving(mux))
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

func validPush() *forav1.PushResourcesRequest {
	return &forav1.PushResourcesRequest{
		Exchange: vectorio.ExchangeHost, TenantId: "tenant-1",
		Entries: []*forav1.ResourceEntry{{Domain: "publisher.test", Path: "/x", Terms: []*forav1.LicenseTerm{{
			Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
			Pricing:   &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "0"},
		}}}},
	}
}

func TestServerVerify_CatalogHandlerRejectsUnsigned(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	origin := &catalogEcho{}
	srv := mountCatalog(
		t,
		origin,
		foraserver.WithKeyResolver(f.resolver),
		foraserver.WithReplayStore(alwaysReplayStore{}),
	)

	unsigned := foraconnect.NewCatalogClient(srv.URL, foraconnect.WithRootCAs(srv.Trust))
	_, err := unsigned.PushResources(context.Background(), validPush())
	if err == nil {
		t.Fatal("unsigned push must be rejected by the catalog server face")
	}
	if got := connectrpc.CodeOf(err); got != connectrpc.CodeUnauthenticated {
		t.Fatalf("unsigned push: want CodeUnauthenticated, got %v (err=%v)", got, err)
	}
	if hits, _ := origin.snapshot(); hits != 0 {
		t.Fatalf("origin PushResources must NOT run on a rejected unsigned push; ran %d times", hits)
	}
}

func TestServerVerify_CatalogHandlerProvesTheSignerToTheOrigin(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	origin := &catalogEcho{}
	client := f.catalogClient(t, origin, nil)
	resp, err := client.PushResources(context.Background(), validPush())
	if err != nil {
		t.Fatalf("PushResources: %v", err)
	}
	if resp.GetAccepted() != 1 {
		t.Errorf("accepted = %d, want 1", resp.GetAccepted())
	}
	hits, callers := origin.snapshot()
	if hits != 1 || len(callers) != 1 || callers[0] != f.keyID {
		t.Errorf("origin saw hits=%d callers=%v, want one call proven as %q", hits, callers, f.keyID)
	}
}

// With strict validation the binding refuses a malformed entry before the origin
// runs, with the protovalidate violation on the InvalidArgument error — the wire
// tier of the two-tier check, applied at the seam as the contract states.
func TestServerVerify_CatalogHandlerValidatesTheEnvelope(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	origin := &catalogEcho{}
	client := f.catalogClient(
		t,
		origin,
		[]foraserver.ServerOption{foraserver.WithValidation(foraconnect.ValidationStrict)},
	)
	bad := validPush()
	bad.Entries[0].Path = "no-leading-slash"
	_, err := client.PushResources(context.Background(), bad)
	if err == nil {
		t.Fatal("a malformed entry must be refused")
	}
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallRefused {
		t.Fatalf("error = %v, want a CallRefused CallError from the validate interceptor", err)
	}
	if hits, _ := origin.snapshot(); hits != 0 {
		t.Fatalf("origin ran %d times on a malformed push; the validate interceptor must refuse first", hits)
	}
}

// The mirror of the case above, and the one the documentation now rests on: with no
// WithValidation the SAME malformed entry reaches the origin. ValidationOff is the
// enum's zero value, so a mount that never names the option and one that explicitly
// opts out are the same request, and neither runs the contract's boundary rules. A
// change to that default belongs with a change to the package doc, which states it;
// this is what makes the two move together.
func TestServerVerify_CatalogHandlerDoesNotValidateByDefault(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	origin := &catalogEcho{}
	client := f.catalogClient(t, origin, nil)
	bad := validPush()
	bad.Entries[0].Path = "no-leading-slash"
	if _, err := client.PushResources(context.Background(), bad); err != nil {
		t.Fatalf("PushResources: %v — with validation off the entry must reach the origin", err)
	}
	if hits, _ := origin.snapshot(); hits != 1 {
		t.Fatalf("origin ran %d times, want 1: without WithValidation nothing checks the envelope", hits)
	}
}
