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
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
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
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/fora.json", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		doc := map[string]any{
			"ver":      helpers.WellKnownManifestVersion,
			"endpoint": origin,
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
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	origin = srv.URL
	return srv.Listener.Addr().String(), &hits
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

// reportUsageError is the CallError a usage report addressed to exchange fails
// with, and the error it wraps, from reportUsage; it fails the test when the
// report does not fail with a CallError.
func reportUsageError(ctx context.Context, t *testing.T, exchange string) (*foraconnect.CallError, error) {
	t.Helper()
	err := reportUsage(ctx, t, &forav1.UsageReport{Exchange: exchange, TransactionId: "txn-1"})
	cerr := callErrorFrom(t, err)
	return cerr, err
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
