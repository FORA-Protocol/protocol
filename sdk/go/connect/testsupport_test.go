package connect_test

// The test helpers the connect_test package's files share.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	connectrpc "connectrpc.com/connect"
	foraadminv1 "github.com/FORA-Protocol/protocol/gen/go/fora/admin/v1"
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// homeClient builds the agent's client, signing as the fixture, with extra options
// appended. Its home Exchange, https://home.invalid, is never dialled by a test that
// uses it: the verbs it drives route to the Exchange the request names, or are refused
// before anything is sent.
func homeClient(sig signingFixture, extra ...foraconnect.ClientOption) *foraconnect.Client {
	return foraconnect.NewClient("https://home.invalid", agentOptions(sig.signer, extra...)...)
}

// pushFails pushes validPush through a catalog client at url that signs as the fixture,
// with opts appended, and returns the CallError the push must fail with.
func pushFails(t *testing.T, url string, sig signingFixture, opts ...foraconnect.ClientOption) *foraconnect.CallError {
	t.Helper()
	_, err := foraconnect.NewCatalogClient(url, agentOptions(sig.signer, opts...)...).
		PushResources(context.Background(), validPush())
	return callErrorFrom(t, err)
}

// agentOptions signs as signer, naming the test agent's directory as its
// Signature-Agent, with extra options appended: the options every signing client in
// this package's tests is built with.
func agentOptions(signer helpers.Signer, extra ...foraconnect.ClientOption) []foraconnect.ClientOption {
	return append([]foraconnect.ClientOption{
		foraconnect.WithSigner(signer), foraconnect.WithSignatureAgent(vectorio.AgentDirectory),
	}, extra...)
}

// agentClient is homeClient presenting the fixture's agent key, with extra options
// appended: the client a delivery fetch is made with.
func agentClient(sig signingFixture, extra ...foraconnect.ClientOption) *foraconnect.Client {
	return homeClient(sig, append([]foraconnect.ClientOption{foraconnect.WithAgentKey(sig.pub)}, extra...)...)
}

// memReplayStore is a minimal in-memory nonce store: SeenOrAdd reports whether a
// nonce has been observed and records it if not. It ignores TTL expiry (a test
// double); the SDK owns WHEN SeenOrAdd is called in fail-closed verification. It
// implements the SDK's injected core.ReplayStore, a dependency the application
// supplies, so it stands in for the application's store, not for the code under test.
type memReplayStore struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

func newMemReplayStore() *memReplayStore {
	return &memReplayStore{seen: map[string]struct{}{}}
}

// SeenOrAdd returns true when nonce was already recorded (a replay), false when
// it is new (and records it). It satisfies the SDK's injected core.ReplayStore.
func (m *memReplayStore) Seen(_ context.Context, nonce string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.seen[nonce]
	return ok, nil
}

func (m *memReplayStore) SeenOrAdd(_ context.Context, nonce string, _ time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.seen[nonce]; ok {
		return true, nil
	}
	m.seen[nonce] = struct{}{}
	return false, nil
}

// Compile-time assertion that the double satisfies the injected SDK interface.
var _ core.ReplayStore = (*memReplayStore)(nil)

func timestampProto(t time.Time) *timestamppb.Timestamp {
	return timestamppb.New(t)
}

// agentOptions are the options of a client that signs with f's key as the test agent
// and names the test agent as its requester, followed by opts.
func (f signingFixture) agentOptions(opts ...foraconnect.ClientOption) []foraconnect.ClientOption {
	return agentOptions(f.signer, append([]foraconnect.ClientOption{
		foraconnect.WithRequester(vectorio.Requester()),
	}, opts...)...)
}

// agentClient is a client of baseURL built with f's agent options, then opts.
func (f signingFixture) agentClient(baseURL string, opts ...foraconnect.ClientOption) *foraconnect.Client {
	return foraconnect.NewClient(baseURL, f.agentOptions(opts...)...)
}

// callErrorFrom is the CallError err is; it fails the test when err is not one.
func callErrorFrom(t *testing.T, err error) *foraconnect.CallError {
	t.Helper()
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) {
		t.Fatalf("error = %v, want a CallError", err)
	}
	return cerr
}

// onEachRPCFace calls the server that answers r on each RPC face of the client, a
// discover, a raw body, the Broker, the catalog and the operator plane, each in a
// parallel subtest, and hands check the error the call ended in.
func onEachRPCFace(t *testing.T, r refusal, check func(t *testing.T, err error)) {
	t.Helper()
	ctx := context.Background()
	faces := []struct {
		name string
		call func(baseURL string) error
	}{
		{"discover", func(baseURL string) error { return discoverError(ctx, baseURL) }},
		{"a raw body", func(baseURL string) error {
			_, err := foraconnect.NewClient(baseURL).Discover(ctx, nil, foraconnect.WithRawBody([]byte{}))
			return err
		}},
		{"the Broker", func(baseURL string) error {
			_, err := foraconnect.NewBrokerClient(baseURL, foraconnect.WithRequester(vectorio.Requester())).
				Resolve(ctx, &forav1.DiscoveryRequest{})
			return err
		}},
		{"the catalog", func(baseURL string) error {
			_, err := foraconnect.NewCatalogClient(baseURL).
				PushResources(ctx, &forav1.PushResourcesRequest{Exchange: vectorio.ExchangeHost})
			return err
		}},
		{"the operator plane", func(baseURL string) error {
			_, err := foraconnect.NewAdminClient(baseURL).SetTenantFeeRate(ctx, &foraadminv1.SetTenantFeeRateRequest{})
			return err
		}},
	}
	for _, face := range faces {
		t.Run(face.name, func(t *testing.T) {
			t.Parallel()
			check(t, face.call(r.serve(t).URL))
		})
	}
}

// discoverError is the error a discover of the test Exchange ends in, on a client of
// baseURL built with opts.
func discoverError(ctx context.Context, baseURL string, opts ...foraconnect.ClientOption) error {
	_, err := foraconnect.NewClient(baseURL, opts...).Discover(ctx, &forav1.ResourceQuery{Exchange: vectorio.ExchangeHost})
	return err
}

// wantCallError fails the test unless err is a CallError of kind want.
func wantCallError(t *testing.T, err error, want foraconnect.CallErrorKind) {
	t.Helper()
	if got := callErrorFrom(t, err).Kind; got != want {
		t.Fatalf("error = %v, want a CallError of kind %v", err, want)
	}
}

// discover runs an empty Discover on client and fails the test if it errs.
func discover(t *testing.T, client *foraconnect.Client) core.DiscoveryResult {
	t.Helper()
	res, err := client.Discover(context.Background(), &forav1.ResourceQuery{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	return res
}

// fixedEndpoint is an EndpointResolver that answers with one endpoint, so a test
// can drive the dial without standing up a manifest server. It is the seam's
// stated purpose.
type fixedEndpoint struct{ endpoint string }

func (f fixedEndpoint) ResolveEndpoint(_ context.Context, _ string) (string, error) {
	return f.endpoint, nil
}

// signingFixture holds the request-signing keypair the L2 client injects as a
// Signer and the resolver the server verify face resolves it through.
type signingFixture struct {
	signer   helpers.Signer
	resolver *helpers.StaticKeyResolver
	keyID    string
	// pub is the public half of the same key. The protocol carries ONE agent
	// identity: the key that signs requests also signs the detached acceptance and
	// is the key a delivery URL is bound to, so tests that verify an acceptance or
	// present a fetch proof need it alongside the Signer.
	pub ed25519.PublicKey
}

// newSigningFixture builds a request-signing keypair, an L1 Signer over it, and a
// static resolver that knows exactly that key — the closed loop the client sign
// face and the server verify face share.
func newSigningFixture(t *testing.T) signingFixture {
	t.Helper()
	// keyid IS the RFC 7638 thumbprint: it is the anchor of the three-way identity
	// an edge checks on a bound fetch, and the value an Exchange binds a delivery
	// URL to. A fixture that used an opaque label could never mint a fetch proof.
	signer, keyID, _, pub := vectorio.FreshSigner(t, helpers.GenerateKey, helpers.NewEd25519Signer)
	return signingFixture{
		signer:   signer,
		resolver: helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{keyID: pub}),
		keyID:    keyID,
		pub:      pub,
	}
}

// catalogEntry is one resource entry a catalog push carries.
func catalogEntry() *forav1.ResourceEntry {
	return &forav1.ResourceEntry{
		Domain: "publisher.test",
		Path:   "/premium/article-42.html",
		Terms: []*forav1.LicenseTerm{{
			Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
			Pricing:   &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "0"},
		}},
	}
}

// validPush is a catalog push that passes every client-side check.
func validPush() *forav1.PushResourcesRequest {
	return &forav1.PushResourcesRequest{
		Exchange: vectorio.ExchangeHost, TenantId: "tenant-1",
		Entries: []*forav1.ResourceEntry{catalogEntry()},
	}
}

// fieldLine is one header line an answer is served with.
type fieldLine struct{ name, value string }

// refusalAnswer serves one fixed answer to every request: the status, the content
// type, the body and each header line in order, a repeated name as repeated lines.
func refusalAnswer(t *testing.T, status int, contentType, body string, lines ...fieldLine) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(refusalHandler(status, contentType, body, lines...))
	t.Cleanup(srv.Close)
	return srv
}

// refusal is one fixed answer, as refusalAnswer serves it.
type refusal struct {
	status      int
	contentType string
	body        string
	lines       []fieldLine
}

// serve is a server that answers r to every request.
func (r refusal) serve(t *testing.T) *httptest.Server {
	t.Helper()
	return refusalAnswer(t, r.status, r.contentType, r.body, r.lines...)
}

// discover is the error a discover ends in against a server that answers r; opts
// build the client.
func (r refusal) discover(t *testing.T, opts ...foraconnect.ClientOption) error {
	t.Helper()
	return discoverError(context.Background(), r.serve(t).URL, opts...)
}

func refusalHandler(status int, contentType, body string, lines ...fieldLine) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		for _, line := range lines {
			w.Header().Add(line.name, line.value)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
}

// registrationData builds the Struct a RegisterRequest carries.
func registrationData(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	s, err := structpb.NewStruct(m)
	if err != nil {
		t.Fatalf("build registration_data: %v", err)
	}
	return s
}

// offerFixture is a discovery-scenario worth of offers: an offer signed by the
// exchange's genuine offer-signing key (good) and one signed by a foreign key
// (doctored). The server returns both; the SDK Verifier must sort them.
type offerFixture struct {
	exchangePub ed25519.PublicKey
	good        *forav1.Offer
	doctored    *forav1.Offer
}

// newOfferFixture mints two offers, signs the first with the exchange key and the
// second with an attacker key, and returns the exchange public key the client's
// KeyResolver will resolve for offer verification.
func newOfferFixture(t *testing.T) offerFixture {
	t.Helper()
	exPub, exPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate exchange offer key: %v", err)
	}
	_, attackerPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate attacker key: %v", err)
	}
	good := sampleOffer("offer-good")
	goodSig, err := helpers.SignOffer(exPriv, good)
	if err != nil {
		t.Fatalf("sign good offer: %v", err)
	}
	good.Signature = goodSig
	good.SignatureAlgorithm = helpers.OfferSignatureAlgorithm

	doctored := sampleOffer("offer-doctored")
	badSig, err := helpers.SignOffer(attackerPriv, doctored) // wrong key
	if err != nil {
		t.Fatalf("sign doctored offer: %v", err)
	}
	doctored.Signature = badSig
	doctored.SignatureAlgorithm = helpers.OfferSignatureAlgorithm

	return offerFixture{exchangePub: exPub, good: good, doctored: doctored}
}

// sampleOffer builds a minimal, valid Offer carrying a future expiry so it is not
// rejected on freshness grounds.
func sampleOffer(id string) *forav1.Offer {
	return &forav1.Offer{
		OfferId: id,
		// A wire-valid offer always names its exchange, and the execute path
		// signs a request acceptance only for offers that do — leaving this
		// empty would route every test around the production branch.
		Exchange:  vectorio.ExchangeHost,
		ExpiresAt: timestampProto(time.Now().Add(1 * time.Hour)),
		Pricing:   &forav1.Pricing{Rate: "0.05", Currency: "USD"},
	}
}

func serveBroker(t *testing.T, sig signingFixture, svc forav1connect.BrokerServiceHandler) *httptest.Server {
	t.Helper()
	path, h := foraserver.NewBrokerServiceHandler(svc, foraserver.WithKeyResolver(sig.resolver))
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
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
