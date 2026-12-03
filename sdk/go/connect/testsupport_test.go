package connect_test

// The test helpers the connect_test package's files share.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	foraadminv1 "github.com/FORA-Protocol/protocol/gen/go/fora/admin/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/admin/v1/foraadminv1connect"
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
	"google.golang.org/protobuf/types/known/timestamppb"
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
	return append([]foraconnect.ClientOption{
		foraconnect.WithSigner(f.signer),
		foraconnect.WithSignatureAgent(vectorio.AgentDirectory),
		foraconnect.WithRequester(vectorio.Requester()),
	}, opts...)
}

// agentClient is a client of baseURL built with f's agent options, then opts.
func (f signingFixture) agentClient(baseURL string, opts ...foraconnect.ClientOption) *foraconnect.Client {
	return foraconnect.NewClient(baseURL, f.agentOptions(opts...)...)
}

// reportUsage is the error a client that signs as the test agent, built with opts
// after its own options, gets back for report, sent under ctx.
func reportUsage(
	ctx context.Context, t *testing.T, report *forav1.UsageReport, opts ...foraconnect.ClientOption,
) error {
	t.Helper()
	sig := newSigningFixture(t)
	client := foraconnect.NewClient(
		"http://home.invalid",
		append(append(
			allowLoopback(t),
			foraconnect.WithSigner(sig.signer),
			foraconnect.WithSignatureAgent(vectorio.AgentDirectory),
		), opts...)...)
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

// reportUsageError is the CallError a usage report addressed to exchange fails
// with, and the error it wraps, from reportUsage; it fails the test when the
// report does not fail with a CallError.
func reportUsageError(ctx context.Context, t *testing.T, exchange string) (*foraconnect.CallError, error) {
	t.Helper()
	err := reportUsage(ctx, t, &forav1.UsageReport{Exchange: exchange, TransactionId: "txn-1"})
	cerr := callErrorFrom(t, err)
	return cerr, err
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

// allowLoopback opts this test out of the production dial posture the way a
// deployment does — through the two documented env flags, read when the client is
// built. There is deliberately no option that removes the guard: injecting a
// transport puts it UNDER the guard, never in place of it, so a test that wants a
// loopback Exchange has to say so the same way an on-prem deployment would.
//
// The well-known resolver is still injected, because reading a manifest over http
// is a scheme choice rather than a guard opt-out.
func allowLoopback(t *testing.T) []foraconnect.ClientOption {
	t.Helper()
	t.Setenv("SKIP_SSRF", "1")
	t.Setenv("ALLOW_INSECURE", "1")
	return []foraconnect.ClientOption{
		foraconnect.WithEndpointResolver(resolvers.NewWellKnownEndpointResolver(
			resolvers.WellKnownOptions{Scheme: "http", HTTP: http.DefaultClient})),
		// The registration reader dials the same manifest over the same scheme, so
		// it takes the same loopback posture. Inert for every verb but Register.
		foraconnect.WithRegistrationRequirements(resolvers.NewWellKnownRequirementsReader(
			resolvers.WellKnownOptions{Scheme: "http", HTTP: http.DefaultClient})),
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
