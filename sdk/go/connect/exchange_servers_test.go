package connect_test

// The test Exchanges the connect_test package's files share: peers that answer as an
// Exchange, behind the SDK's server verify face or with its own well-known manifest.
// They sit in a file that declares no test (ADR-003 rule 5).

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"sync"
	"testing"

	connectrpc "connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// groupExchange serves a ResourceResponse in whichever offer representation a
// test needs, and records the report and dispute it received.
type groupExchange struct {
	forav1connect.UnimplementedExchangeServiceHandler
	groups []*forav1.OfferGroup
	flat   []*forav1.Offer

	gotReport  *forav1.UsageReport
	gotDispute *forav1.DisputeRequest
}

func (g *groupExchange) DiscoverResources(
	_ context.Context, _ *connectrpc.Request[forav1.ResourceQuery],
) (*connectrpc.Response[forav1.ResourceResponse], error) {
	answer := stack.Discovery(g.flat...)
	answer.Msg.OfferGroups = g.groups
	return answer, nil
}

func (g *groupExchange) ReportUsage(
	_ context.Context, req *connectrpc.Request[forav1.UsageReport],
) (*connectrpc.Response[forav1.UsageReportResponse], error) {
	g.gotReport = req.Msg
	return connectrpc.NewResponse(&forav1.UsageReportResponse{
		Ver: helpers.ProtocolVersion, ReportId: "report-1",
	}), nil
}

func (g *groupExchange) DisputeTransaction(
	_ context.Context, req *connectrpc.Request[forav1.DisputeRequest],
) (*connectrpc.Response[forav1.DisputeResponse], error) {
	g.gotDispute = req.Msg
	return connectrpc.NewResponse(&forav1.DisputeResponse{
		Ver: helpers.ProtocolVersion, DisputeId: proto.String("dispute-1"),
	}), nil
}

// verifyingExchange routes the Exchange service's procedures to svc behind the SDK's
// server verify face, which resolves request-signing keys through sig's resolver,
// with the further server options opts.
func verifyingExchange(
	sig signingFixture, svc forav1connect.ExchangeServiceHandler, opts ...foraserver.ServerOption,
) http.Handler {
	path, h := foraserver.NewExchangeServiceHandler(svc, append([]foraserver.ServerOption{
		foraserver.WithKeyResolver(sig.resolver), foraserver.WithReplayStore(harness.NewReplayStore()),
	}, opts...)...)
	return harness.Mount(path, h)
}

// serveExchange serves verifyingExchange as a peer.
func serveExchange(
	t *testing.T, sig signingFixture, svc forav1connect.ExchangeServiceHandler, opts ...foraserver.ServerOption,
) *harness.Peer {
	t.Helper()
	return harness.NewPeer(t, harness.Serving(verifyingExchange(sig, svc, opts...)))
}

type recordingExecute struct {
	forav1connect.UnimplementedExchangeServiceHandler
	req *forav1.TransactionRequest
}

func (r *recordingExecute) ExecuteTransaction(
	_ context.Context, req *connectrpc.Request[forav1.TransactionRequest],
) (*connectrpc.Response[forav1.TransactionResponse], error) {
	r.req = req.Msg
	return connectrpc.NewResponse(&forav1.TransactionResponse{Ver: helpers.ProtocolVersion}), nil
}

// selfAdvertisingExchange stands up ONE host serving both the Exchange's RPC endpoint and
// its own /.well-known/fora.json, as a real Exchange does and the same-host check
// requires. The manifest advertises the host's own origin, so the endpoint is anchored
// to the domain it was resolved from. The domain a report routes on is its Host, and
// ManifestHits counts the well-known fetches.
func selfAdvertisingExchange(
	t *testing.T, sig signingFixture, svc forav1connect.ExchangeServiceHandler,
) *stack.Exchange {
	t.Helper()
	return selfAdvertisingExchangeWith(t, sig, svc, nil)
}

// selfAdvertisingExchangeWith is the same host with extra manifest members, for the
// account verbs, which read terms_digest and the published data_schema out of the very
// document that advertises the endpoint.
func selfAdvertisingExchangeWith(
	t *testing.T, sig signingFixture, svc forav1connect.ExchangeServiceHandler,
	extra func() map[string]any,
) *stack.Exchange {
	t.Helper()
	ex := stack.NewExchange(t, harness.Serving(verifyingExchange(sig, svc)))
	ex.ManifestMembers(extra)
	return ex
}

// stubExchange is a minimal ExchangeService that echoes a fixed offer set from
// Discover and a fixed TransactionResponse from Execute. It is the ORIGIN behind
// the SDK's server verify face — not a mock of the SDK, but the app service the
// SDK wraps. Like a real platform handler it OWNS the unauthenticated rejection:
// the seam verifies only requests that present a signature, and an unsigned
// request reaches the handler, which rejects before acting.
type stubExchange struct {
	forav1connect.UnimplementedExchangeServiceHandler
	offers []*forav1.Offer
	// gotExecute records the last TransactionRequest the origin observed, so a test
	// can assert what the CLIENT put on the wire rather than only that the call
	// succeeded. The SSOT guard bans a bare Ver literal but cannot see an OMITTED
	// one, so this is what stops ver silently going missing again.
	//
	// Guarded, like every other recording double in this SDK: the handler runs on
	// the httptest server's goroutine and the assertion reads from the test's, so
	// the write and the read are only ordered by luck today — one test issuing two
	// calls, or a run under -race, is enough to lose that.
	mu         sync.Mutex
	gotExecute *forav1.TransactionRequest
	gotQuery   *forav1.ResourceQuery
}

// lastQuery returns the last query the origin observed.
func (s *stubExchange) lastQuery() *forav1.ResourceQuery {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gotQuery
}

// lastExecute returns the last request the origin observed.
func (s *stubExchange) lastExecute() *forav1.TransactionRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gotExecute
}

func (s *stubExchange) DiscoverResources(
	ctx context.Context, req *connectrpc.Request[forav1.ResourceQuery],
) (*connectrpc.Response[forav1.ResourceResponse], error) {
	s.mu.Lock()
	s.gotQuery = req.Msg
	s.mu.Unlock()
	if _, err := stack.RequireVerified(ctx); err != nil {
		return nil, err
	}
	return connectrpc.NewResponse(&forav1.ResourceResponse{Exchange: vectorio.ExchangeHost, Offers: s.offers}), nil
}

func (s *stubExchange) ExecuteTransaction(
	ctx context.Context, req *connectrpc.Request[forav1.TransactionRequest],
) (*connectrpc.Response[forav1.TransactionResponse], error) {
	s.mu.Lock()
	s.gotExecute = req.Msg
	s.mu.Unlock()
	if _, err := stack.RequireVerified(ctx); err != nil {
		return nil, err
	}
	return connectrpc.NewResponse(&forav1.TransactionResponse{Ver: helpers.ProtocolVersion}), nil
}

// newVerifyingServer stands up an httptest server whose ExchangeService handler is
// wrapped by the SDK server verify face (connectserver), resolving request-signing
// keys through the injected resolver and deduping through the injected replay store.
// This is the server side of the closed round-trip.
func newVerifyingServer(
	t *testing.T,
	sig signingFixture,
	replay core.ReplayStore,
	offers []*forav1.Offer,
) *harness.Peer {
	t.Helper()
	srv, _ := newVerifyingServerStub(t, sig, replay, offers)
	return srv
}

// newVerifyingServerStub is newVerifyingServer plus a handle on the origin, for
// the tests that assert what the client actually SENT rather than only that the
// round-trip succeeded.
func newVerifyingServerStub(
	t *testing.T,
	sig signingFixture,
	replay core.ReplayStore,
	offers []*forav1.Offer,
) (*harness.Peer, *stubExchange) {
	t.Helper()
	origin := &stubExchange{offers: offers}
	return serveExchange(t, sig, origin, foraserver.WithReplayStore(replay)), origin
}

// servedVerifiedOffer starts a verifying Exchange stub that offers one good offer, and
// returns the agent's client of it, the offer discovered and verified through it, the
// stub, which records the purchase, and the agent's public key, which signs the
// purchase's acceptances. Discover sends the caller's query unmodified,
// so the query it sends is stamped with the version from the constant, as the contract
// requires of a sender.
func servedVerifiedOffer(t *testing.T) (*foraconnect.Client, core.VerifiedOffer, *stubExchange, ed25519.PublicKey) {
	t.Helper()
	sig := newSigningFixture(t)
	off := newOfferFixture(t)
	srv, origin := newVerifyingServerStub(t, sig, harness.NewReplayStore(), []*forav1.Offer{off.good})
	client := sig.agentClient(srv, foraconnect.WithOfferKey(vectorio.ExchangeHost, off.exchangePub))
	query := stack.ValidQuery()
	query.Ver = helpers.ProtocolVersion
	res, err := client.Discover(context.Background(), query)
	if err != nil || len(res.Verified()) != 1 {
		t.Fatalf("Discover: %v, %d verified; want one", err, len(res.Verified()))
	}
	return client, res.Verified()[0], origin, sig.pub
}
