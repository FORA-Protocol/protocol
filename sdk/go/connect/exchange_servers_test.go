package connect_test

// The test Exchanges the connect_test package's files share: servers that answer as
// an Exchange, behind the SDK's server verify face or with its own well-known
// manifest. They sit in a file that declares no test (ADR-003 rule 5).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	connectrpc "connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// loopbackManifestServer stands up an Exchange that advertises ITSELF in its
// well-known manifest and serves everything else from rest.
//
// The manifest route and the late-bound origin are the same five lines wherever a
// test drives the offer-derived leg; only the catch-all differs — a redirect, a
// refusal, a real RPC handler. Parameterising the catch-all is what keeps the
// self-advertising part from being retyped per test, where it can quietly drift
// into advertising something else.
//
// Returns the BARE domain, which is what a UsageReport carries: the exchange
// field names a domain, never an origin.
// It also returns the well-known FETCH COUNT, which is how the caching tests tell
// a second resolve that hit the cache from one that went back to the network.
func loopbackManifestServer(t *testing.T, rest http.Handler) (string, *atomic.Int64) {
	t.Helper()
	return loopbackManifestServerWith(t, rest, nil)
}

// loopbackManifestServerWith is the same server with extra manifest members —
// terms_digest and the account_registration block, which the account verbs read
// and nothing else does. The extras are read per request rather than captured, so
// a test can revise the served document between calls and prove a read went back
// to the network.
//
// The body always names the Exchange role, because a real manifest does: the
// contract makes the field required, and the registration reader refuses a
// document that omits it.
func loopbackManifestServerWith(
	t *testing.T, rest http.Handler, extra func() map[string]any,
) (string, *atomic.Int64) {
	t.Helper()
	var (
		hits   atomic.Int64
		origin string
	)
	srv := httptest.NewServer(selfAdvertising(func() string { return origin }, rest, extra, &hits))
	t.Cleanup(srv.Close)
	origin = srv.URL
	return srv.Listener.Addr().String(), &hits
}

// selfAdvertising serves an Exchange's well-known manifest naming origin() as its
// endpoint, with the extra members, counting each fetch in hits, and everything
// else from rest. origin is read per request, so a server can learn its own URL
// after it starts.
func selfAdvertising(
	origin func() string, rest http.Handler, extra func() map[string]any, hits *atomic.Int64,
) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(helpers.WellKnownPath, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		doc := map[string]any{
			"ver":      helpers.WellKnownManifestVersion,
			"endpoint": origin(),
			"role":     "ROLE_EXCHANGE",
		}
		if extra != nil {
			for k, v := range extra() {
				doc[k] = v
			}
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.Handle("/", rest)
	return mux
}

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
	return connectrpc.NewResponse(&forav1.ResourceResponse{
		Exchange:    vectorio.ExchangeHost,
		Offers:      g.flat,
		OfferGroups: g.groups,
	}), nil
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
		foraserver.WithKeyResolver(sig.resolver),
	}, opts...)...)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	return mux
}

// serveExchange serves verifyingExchange on loopback, closed when the test ends.
func serveExchange(
	t *testing.T, sig signingFixture, svc forav1connect.ExchangeServiceHandler, opts ...foraserver.ServerOption,
) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(verifyingExchange(sig, svc, opts...))
	t.Cleanup(srv.Close)
	return srv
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

// selfAdvertisingExchange stands up ONE host serving both the Exchange's RPC
// endpoint and its own /.well-known/fora.json — which is what a real Exchange
// does, and what the same-host check requires. The manifest advertises the
// server's own origin, so the endpoint is anchored to the domain it was resolved
// from. It returns the bare domain a report routes on, plus the well-known fetch
// counter.
func selfAdvertisingExchange(
	t *testing.T,
	sig signingFixture,
	svc forav1connect.ExchangeServiceHandler,
) (string, *atomic.Int64) {
	t.Helper()
	return selfAdvertisingExchangeWith(t, sig, svc, nil)
}

// selfAdvertisingExchangeWith is the same host with extra manifest members, for
// the account verbs, which read terms_digest and the published data_schema out of
// the very document that advertises the endpoint.
func selfAdvertisingExchangeWith(
	t *testing.T, sig signingFixture, svc forav1connect.ExchangeServiceHandler,
	extra func() map[string]any,
) (string, *atomic.Int64) {
	t.Helper()
	// The manifest half is loopbackManifestServer's, so the self-advertising part
	// is written once. This is the "a real RPC handler" case its catch-all takes.
	return loopbackManifestServerWith(t, verifyingExchange(sig, svc), extra)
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
}

// lastExecute returns the last request the origin observed.
func (s *stubExchange) lastExecute() *forav1.TransactionRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gotExecute
}

// requireVerified mirrors the platform handlers' auth guard: no verified
// signature in context → typed Unauthenticated, before any side effect.
func requireVerified(ctx context.Context) error {
	if helpers.FromContext(ctx) == nil {
		return connectrpc.NewError(connectrpc.CodeUnauthenticated, errors.New("origin: unverified caller"))
	}
	return nil
}

func (s *stubExchange) DiscoverResources(
	ctx context.Context, _ *connectrpc.Request[forav1.ResourceQuery],
) (*connectrpc.Response[forav1.ResourceResponse], error) {
	if err := requireVerified(ctx); err != nil {
		return nil, err
	}
	return connectrpc.NewResponse(&forav1.ResourceResponse{Offers: s.offers}), nil
}

func (s *stubExchange) ExecuteTransaction(
	ctx context.Context, req *connectrpc.Request[forav1.TransactionRequest],
) (*connectrpc.Response[forav1.TransactionResponse], error) {
	s.mu.Lock()
	s.gotExecute = req.Msg
	s.mu.Unlock()
	if err := requireVerified(ctx); err != nil {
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
) *httptest.Server {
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
) (*httptest.Server, *stubExchange) {
	t.Helper()
	origin := &stubExchange{offers: offers}
	return serveExchange(t, sig, origin, foraserver.WithReplayStore(replay)), origin
}
