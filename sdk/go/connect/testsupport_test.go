package connect_test

// The test helpers the connect_test package's files share.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// undialledHome is the home Exchange of a client whose test never dials it: the verbs
// such a test drives route to the Exchange the request names, or are refused before
// anything is sent.
const undialledHome = "https://home.invalid"

// pushFails pushes validPush through a catalog client of the peer p that acts as the
// fixture's agent and trusts p, with opts appended, and returns the CallError the push
// must fail with.
func pushFails(
	t *testing.T, p *harness.Peer, sig signingFixture, opts ...foraconnect.ClientOption,
) *foraconnect.CallError {
	t.Helper()
	_, err := foraconnect.NewCatalogClient(p.URL, sig.agentOptions(append(trusting(p), opts...)...)...).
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
		foraconnect.WithSignatureAgent(harness.AgentDirectory),
		foraconnect.WithRequester(harness.Requester()),
		foraconnect.WithAgentKey(f.pub),
	}, opts...)
}

// agentClient is a client of the peer p, trusting it, built with f's agent options, then
// opts.
func (f signingFixture) agentClient(p *harness.Peer, opts ...foraconnect.ClientOption) *foraconnect.Client {
	return foraconnect.NewClient(p.URL, f.agentOptions(append(
		[]foraconnect.ClientOption{foraconnect.WithRootCAs(p.Trust)}, opts...)...)...)
}

// undialledClient is a client of the undialled home Exchange, built with f's agent options,
// then opts. A test whose verbs route elsewhere, or are refused before anything is sent,
// uses it; a client of a peer is agentClient.
func (f signingFixture) undialledClient(opts ...foraconnect.ClientOption) *foraconnect.Client {
	return foraconnect.NewClient(undialledHome, f.agentOptions(opts...)...)
}

// trusting is the options of a client that trusts the peer p, for a test that builds the
// rest of its client's options itself.
func trusting(p *harness.Peer) []foraconnect.ClientOption {
	return []foraconnect.ClientOption{foraconnect.WithRootCAs(p.Trust)}
}

// fetchClient is a client that fetches from the peer content: it trusts content, signs as
// the test agent with f's key and holds the public half of that key, which a bound fetch
// presents a proof from, then opts.
func (f signingFixture) fetchClient(content *harness.Peer, opts ...foraconnect.ClientOption) *foraconnect.Client {
	return foraconnect.NewClient("https://home.invalid", append([]foraconnect.ClientOption{
		foraconnect.WithRootCAs(content.Trust),
		foraconnect.WithSigner(f.signer),
		foraconnect.WithSignatureAgent(harness.AgentDirectory),
		foraconnect.WithAgentKey(f.pub),
	}, opts...)...)
}

// reportUsage is the error a client that signs as the test agent, built with opts
// after its own options, gets back for report, sent under ctx. A report routed to a peer
// needs the option that trusts it (foraconnect.WithRootCAs).
func reportUsage(
	ctx context.Context, t *testing.T, report *forav1.UsageReport, opts ...foraconnect.ClientOption,
) error {
	t.Helper()
	sig := newSigningFixture(t)
	client := foraconnect.NewClient(
		"https://home.invalid",
		append([]foraconnect.ClientOption{
			foraconnect.WithSigner(sig.signer),
			foraconnect.WithSignatureAgent(harness.AgentDirectory),
		}, opts...)...)
	_, err := client.ReportUsage(ctx, report)
	return err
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
		{"Exchange", forav1connect.ExchangeServiceDiscoverResourcesProcedure, discoverAt},
		{
			"Broker", forav1connect.BrokerServiceResolveProcedure,
			func(ctx context.Context, baseURL string, opts ...foraconnect.ClientOption) error {
				opts = append([]foraconnect.ClientOption{foraconnect.WithRequester(harness.Requester())}, opts...)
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
		call: func(ctx context.Context, baseURL string, opts ...foraconnect.ClientOption) error {
			_, err := foraconnect.NewClient(baseURL, opts...).Discover(ctx, nil, foraconnect.WithRawBody([]byte{}))
			return err
		},
	}
	for _, face := range append(homeFaces(), rawBody) {
		t.Run(face.name, func(t *testing.T) {
			t.Parallel()
			p := r.serve(t)
			check(t, face.call(context.Background(), p.URL, foraconnect.WithRootCAs(p.Trust)))
		})
	}
}

// wantCallError fails the test unless err is a CallError of kind want.
func wantCallError(t *testing.T, err error, want foraconnect.CallErrorKind) {
	t.Helper()
	if got := callErrorFrom(t, err).Kind; got != want {
		t.Fatalf("error = %v, want a CallError of kind %v", err, want)
	}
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
	k := harness.Key(t, "signing-fixture")
	signer, keyID := stack.Signer(t, k)
	pub := k.Public
	return signingFixture{
		signer:   signer,
		resolver: helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{keyID: pub}),
		keyID:    keyID,
		pub:      pub,
	}
}

// discoverError is the error a discover of the test Exchange ends in, on a client of the
// peer p that trusts it and is built with opts.
func discoverError(ctx context.Context, p *harness.Peer, opts ...foraconnect.ClientOption) error {
	return discoverAt(ctx, p.URL, append([]foraconnect.ClientOption{foraconnect.WithRootCAs(p.Trust)}, opts...)...)
}

// discoverAt is the error a discover of the test Exchange ends in, on a client of baseURL
// built with opts.
func discoverAt(ctx context.Context, baseURL string, opts ...foraconnect.ClientOption) error {
	_, err := foraconnect.NewClient(baseURL, opts...).Discover(ctx, &forav1.ResourceQuery{Exchange: vectorio.ExchangeHost})
	return err
}

// reportUsageError is the CallError a usage report addressed to the Exchange at exchange
// fails with, and the error it wraps, from reportUsage, which trusts exchange; it
// fails the test when the report does not fail with a CallError.
func reportUsageError(ctx context.Context, t *testing.T, exchange *harness.Peer) (*foraconnect.CallError, error) {
	t.Helper()
	err := reportUsage(ctx, t, &forav1.UsageReport{Exchange: exchange.Host, TransactionId: "txn-1"},
		foraconnect.WithRootCAs(exchange.Trust))
	cerr := callErrorFrom(t, err)
	return cerr, err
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

// refusalAnswer starts a peer that serves one fixed answer to every request: the status,
// the content type, the body and each header line in order, a repeated name as repeated
// lines.
func refusalAnswer(t *testing.T, status int, contentType, body string, lines ...fieldLine) *harness.Peer {
	t.Helper()
	return refusal{status, contentType, body, lines}.serve(t)
}

// refusal is one fixed answer, as refusalAnswer serves it.
type refusal struct {
	status      int
	contentType string
	body        string
	lines       []fieldLine
}

// answer is r as the answer a peer sends.
func (r refusal) answer() harness.Answer {
	a := harness.Bytes([]byte(r.body)).WithStatus(r.status).WithHeader("Content-Type", r.contentType)
	for _, line := range r.lines {
		a = a.WithHeader(line.name, line.value)
	}
	return a
}

// serve is a peer that answers r to every request.
func (r refusal) serve(t *testing.T) *harness.Peer {
	t.Helper()
	peer := harness.NewPeer(t)
	peer.Answer(r.answer())
	return peer
}

// fetch is the failure a delivery fetch ends in against an edge that answers r: the client
// acts as sig's agent and fetches /doc?agent_id=tp. The delivery leg dials https only,
// through the SSRF guard, so the edge is a peer on the peer network. It fails the test
// unless the edge received exactly the one request for /doc.
func (r refusal) fetch(t *testing.T, sig signingFixture) *foraconnect.CallError {
	t.Helper()
	edge := r.serve(t)
	_, err := sig.fetchClient(edge).Fetch(context.Background(), edge.URL+"/doc?agent_id=tp")
	if got := edge.Only(t).Path; got != "/doc" {
		t.Fatalf("the edge received a request for %s, want /doc", got)
	}
	return callErrorFrom(t, err)
}

// edgeReason is the answer a delivery edge refuses with in its own vocabulary: a 403
// whose JSON body names the refusal token.
func edgeReason(token string) refusal {
	return refusal{
		status: http.StatusForbidden, contentType: "application/json",
		body: fmt.Sprintf(`{"reason":%q}`, token),
	}
}

// discover is the error a discover ends in against a peer that answers r; opts build the
// client.
func (r refusal) discover(t *testing.T, opts ...foraconnect.ClientOption) error {
	t.Helper()
	return discoverError(context.Background(), r.serve(t), opts...)
}

func serveBroker(t *testing.T, sig signingFixture, svc forav1connect.BrokerServiceHandler) *harness.Peer {
	t.Helper()
	path, h := foraserver.NewBrokerServiceHandler(svc, foraserver.WithKeyResolver(sig.resolver))
	mux := http.NewServeMux()
	mux.Handle(path, h)
	return harness.NewPeer(t, harness.Serving(mux), harness.Named("broker"))
}

// brokerClient is a Broker client of the peer srv, trusting it, built with sig's agent
// options, then extra.
func brokerClient(srv *harness.Peer, sig signingFixture, extra ...foraconnect.ClientOption) *foraconnect.BrokerClient {
	return foraconnect.NewBrokerClient(srv.URL, sig.agentOptions(append(
		[]foraconnect.ClientOption{foraconnect.WithRootCAs(srv.Trust)}, extra...)...)...)
}

// discoverAll is what client's discover of every resource returns; it fails the test when the
// discover fails.
func discoverAll(t *testing.T, client *foraconnect.Client) core.DiscoveryResult {
	t.Helper()
	res, err := client.Discover(context.Background(), &forav1.ResourceQuery{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	return res
}

// fetchedRequestID is the request ID that client's fetch of a document from the peer content
// sent to it; it fails the test when the fetch fails.
func fetchedRequestID(t *testing.T, client *foraconnect.Client, content *harness.Peer) string {
	t.Helper()
	if _, err := client.Fetch(context.Background(), content.URL+"/doc?agent_id=tp"); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	got, _ := content.Only(t).Header(helpers.RequestIDHeader)
	return got
}

// reportUsageToAnswering is the error a usage report fails with when it is routed, as the
// leg an offer names, to an Exchange that serves answer to every request.
func reportUsageToAnswering(t *testing.T, answer harness.Answer) error {
	t.Helper()
	ex := stack.NewExchange(t)
	ex.Answer(answer)
	return reportUsage(context.Background(), t, &forav1.UsageReport{
		Exchange:      ex.Host,
		TransactionId: "txn-1",
		Usage:         &forav1.Usage{Function: []string{"ai-input"}},
	}, foraconnect.WithRootCAs(ex.Trust))
}

// exchangePublishingSchema is an Exchange serving svc that publishes schema as its
// registration data_schema, in the manifest that advertises its endpoint.
func exchangePublishingSchema(
	t *testing.T, sig signingFixture, svc forav1connect.ExchangeServiceHandler, schema string,
) *stack.Exchange {
	t.Helper()
	return selfAdvertisingExchangeWith(t, sig, svc, func() map[string]any {
		return map[string]any{
			"account_registration": map[string]any{
				"data_schema": json.RawMessage(schema),
			},
		}
	})
}

// sortOne sorts o with a Verifier in mode, reading keys from keys, and requires it
// verified.
func sortOne(t *testing.T, mode core.Mode, keys helpers.KeyResolver, o *forav1.Offer) core.VerifiedOffer {
	t.Helper()
	sorted := core.NewVerifier(mode, keys, harness.Wall).Sort(context.Background(), []*forav1.Offer{o})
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
