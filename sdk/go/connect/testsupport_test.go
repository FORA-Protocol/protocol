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

	foraadminv1 "github.com/FORA-Protocol/protocol/gen/go/fora/admin/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/admin/v1/foraadminv1connect"
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/loopback"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// undialledHome is the home Exchange of a client whose test never dials it: the verbs
// such a test drives route to the Exchange the request names, or are refused before
// anything is sent.
const undialledHome = "https://home.invalid"

// pushFails pushes validPush through a catalog client at url that signs as the fixture,
// with opts appended, and returns the CallError the push must fail with.
func pushFails(t *testing.T, url string, sig signingFixture, opts ...foraconnect.ClientOption) *foraconnect.CallError {
	t.Helper()
	_, err := foraconnect.NewCatalogClient(url, sig.agentOptions(opts...)...).
		PushResources(context.Background(), validPush())
	return callErrorFrom(t, err)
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

// agentOptions are the options of a client that acts as the test agent with f's key,
// followed by opts: it signs with the key, names the test agent's directory as its
// Signature-Agent and the test agent as its requester, and presents the key's public
// half on a delivery fetch. A test that needs one of these absent or different appends
// the option that says so, such as WithRequester(nil).
func (f signingFixture) agentOptions(opts ...foraconnect.ClientOption) []foraconnect.ClientOption {
	return append([]foraconnect.ClientOption{
		foraconnect.WithSigner(f.signer),
		foraconnect.WithSignatureAgent(vectorio.AgentDirectory),
		foraconnect.WithRequester(vectorio.Requester()),
		foraconnect.WithAgentKey(f.pub),
	}, opts...)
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

// rpcFace is the home leg of one client: the call it makes to the server at baseURL
// on a client built with opts, and the procedure that call sends.
type rpcFace struct {
	name      string
	procedure string
	call      func(ctx context.Context, baseURL string, opts ...foraconnect.ClientOption) error
}

// homeFaces is the home leg of each client, in one call each: the Exchange's discover,
// the Broker's resolve, the catalog's push and the operator plane's fee-rate call.
func homeFaces() []rpcFace {
	return []rpcFace{
		{"Exchange", forav1connect.ExchangeServiceDiscoverResourcesProcedure, discoverError},
		{
			"Broker", forav1connect.BrokerServiceResolveProcedure,
			func(ctx context.Context, baseURL string, opts ...foraconnect.ClientOption) error {
				opts = append([]foraconnect.ClientOption{foraconnect.WithRequester(vectorio.Requester())}, opts...)
				_, err := foraconnect.NewBrokerClient(baseURL, opts...).Resolve(ctx, &forav1.DiscoveryRequest{})
				return err
			},
		},
		{
			"Catalog", forav1connect.CatalogServicePushResourcesProcedure,
			func(ctx context.Context, baseURL string, opts ...foraconnect.ClientOption) error {
				_, err := foraconnect.NewCatalogClient(baseURL, opts...).
					PushResources(ctx, &forav1.PushResourcesRequest{Exchange: vectorio.ExchangeHost})
				return err
			},
		},
		{
			"Admin", foraadminv1connect.AdminServiceSetTenantFeeRateProcedure,
			func(ctx context.Context, baseURL string, opts ...foraconnect.ClientOption) error {
				_, err := foraconnect.NewAdminClient(baseURL, opts...).
					SetTenantFeeRate(ctx, &foraadminv1.SetTenantFeeRateRequest{})
				return err
			},
		},
	}
}

// onEachRPCFace calls the server that answers r on each RPC face of the client, the
// home leg of each client (homeFaces) and a discover with a raw body, each in a
// parallel subtest, and hands check the error the call ended in.
func onEachRPCFace(t *testing.T, r refusal, check func(t *testing.T, err error)) {
	t.Helper()
	rawBody := rpcFace{
		name: "a raw body",
		call: func(ctx context.Context, baseURL string, _ ...foraconnect.ClientOption) error {
			_, err := foraconnect.NewClient(baseURL).Discover(ctx, nil, foraconnect.WithRawBody([]byte{}))
			return err
		},
	}
	for _, face := range append(homeFaces(), rawBody) {
		t.Run(face.name, func(t *testing.T) {
			t.Parallel()
			check(t, face.call(context.Background(), r.serve(t).URL))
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
	return refusal{status: status, contentType: contentType, body: body, lines: lines}.serve(t)
}

// refusal is one fixed answer, as refusalAnswer serves it.
type refusal struct {
	status      int
	contentType string
	body        string
	lines       []fieldLine
}

// answer is r as the harness's fixed answer, which every server here and every peer
// that gives r writes.
func (r refusal) answer() loopback.Answer {
	header := http.Header{}
	for _, line := range r.lines {
		header.Add(line.name, line.value)
	}
	return loopback.Answer{Status: r.status, ContentType: r.contentType, Header: header, Body: r.body}
}

// serve is a server that answers r to every request.
func (r refusal) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(r.answer())
	t.Cleanup(srv.Close)
	return srv
}

// discover is the error a discover ends in against a server that answers r; opts
// build the client.
func (r refusal) discover(t *testing.T, opts ...foraconnect.ClientOption) error {
	t.Helper()
	return discoverError(context.Background(), r.serve(t).URL, opts...)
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

func serveBroker(t *testing.T, sig signingFixture, svc forav1connect.BrokerServiceHandler) *httptest.Server {
	t.Helper()
	path, h := foraserver.NewBrokerServiceHandler(svc, foraserver.WithKeyResolver(sig.resolver))
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// sortOne sorts o with a Verifier in mode, reading keys from keys, and requires it
// verified.
func sortOne(t *testing.T, mode core.Mode, keys helpers.KeyResolver, o *forav1.Offer) core.VerifiedOffer {
	t.Helper()
	sorted := core.NewVerifier(mode, keys, time.Now).Sort(context.Background(), []*forav1.Offer{o})
	if len(sorted.Verified) != 1 {
		t.Fatalf("the offer did not verify: %+v", sorted.Rejected)
	}
	return sorted.Verified[0]
}

// verifyStrict is o as a strict Verifier verifies it under key, the offer-signing key
// of vectorio.ExchangeHost; it fails the test when o does not verify.
func verifyStrict(t *testing.T, o *forav1.Offer, key ed25519.PublicKey) core.VerifiedOffer {
	t.Helper()
	keys := helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{vectorio.ExchangeHost: key})
	return sortOne(t, core.Strict, keys, o)
}
