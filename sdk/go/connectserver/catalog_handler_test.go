package connectserver_test

// The CatalogService handler binding: the exchange-operator role's starting point
// for the publisher-facing RPCs. It must compose the same request-id · verify ·
// validate · error-detail stack as the Exchange and Broker bindings — an unsigned
// push never reaches the origin, a signed one arrives with the proven signature in
// context, and a malformed entry is refused by the validate interceptor before the
// origin sees it.

import (
	"context"
	"testing"

	connectrpc "connectrpc.com/connect"

	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

func TestServerVerify_CatalogHandlerRejectsUnsigned(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	origin := &catalogEcho{}
	srv := mountCatalog(
		t,
		origin,
		foraserver.WithKeyResolver(f.resolver),
		foraserver.WithReplayStore(harness.ReplayAll{}),
	)

	unsigned := foraconnect.NewCatalogClient(srv.URL, foraconnect.WithRootCAs(srv.Trust))
	_, err := unsigned.PushResources(context.Background(), stack.ValidPush())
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
	resp, err := client.PushResources(context.Background(), stack.ValidPush())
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

// The binding refuses a malformed entry before the origin runs, with the protovalidate
// violation on the InvalidArgument error — the wire tier of the two-tier check, applied
// at the seam as the contract states. No option turns it off.
func TestServerVerify_CatalogHandlerValidatesTheEnvelope(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	origin := &catalogEcho{}
	srv := mountCatalog(t, origin, foraserver.WithKeyResolver(f.resolver),
		foraserver.WithReplayStore(harness.NewReplayStore()))
	// The client's own validation would refuse a malformed entry before it is sent, so the
	// push goes over the signing transport directly, as a client that sends what the
	// contract forbids would.
	client := forav1connect.NewCatalogServiceClient(
		harness.ClientOver(t, core.NewSigningTransport(f.signer, harness.OwnTransport(t, srv.Target),
			core.WithSignatureAgent(harness.AgentDirectory))),
		srv.URL)
	bad := stack.ValidPush()
	bad.Entries[0].Path = "no-leading-slash"
	_, err := client.PushResources(context.Background(), connectrpc.NewRequest(bad))
	if err == nil {
		t.Fatal("a malformed entry must be refused")
	}
	if got := connectrpc.CodeOf(err); got != connectrpc.CodeInvalidArgument {
		t.Fatalf("error = %v, want CodeInvalidArgument from the validate interceptor", err)
	}
	if hits, _ := origin.snapshot(); hits != 0 {
		t.Fatalf("origin ran %d times on a malformed push; the validate interceptor must refuse first", hits)
	}
}
