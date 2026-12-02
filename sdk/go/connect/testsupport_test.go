package connect_test

// Shared test support for the sdk/go L2 connect suite: code that more than one of
// its files uses, in a file that declares no test (ADR-003 rule 5). It includes an
// in-memory ReplayStore test-double and a timestamp helper, and the fixtures the
// trust-leg table (root_cas_legs_test.go) shares with the tests: fixedEndpoint and
// newSigningFixture. The ReplayStore double implements the SDK's
// injected core.ReplayStore interface — it is an APPLICATION-supplied dependency
// the SDK orchestrates over (the KeyResolver-shaped middle), NOT a mock of the
// code under test. The SDK owns the replay-check control-flow; the app owns the
// store and its TTL policy (reference-implementation ADR-020 §3). Relocated verbatim from
// sdk/go/fora on the core/connect split (fora.ReplayStore → core.ReplayStore).

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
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
	return strings.TrimPrefix(srv.URL, "http://"), &hits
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
// double); the SDK owns WHEN SeenOrAdd is called in fail-closed verification.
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

// testRequester is the agent identity the execute path requires. A purchase
// carries a detached acceptance covering the requester, so a client that has not
// been told who it is cannot buy — these tests supply one the way an application
// would.
func testRequester() *forav1.Requester {
	return &forav1.Requester{
		Id:     "https://agent.test",
		Domain: "agent.test",
		Type:   forav1.RequesterType_REQUESTER_TYPE_AGENT,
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
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate request-signing key: %v", err)
	}
	// keyid IS the RFC 7638 thumbprint: it is the anchor of the three-way identity
	// an edge checks on a bound fetch, and the value an Exchange binds a delivery
	// URL to. A fixture that used an opaque label could never mint a fetch proof.
	keyID, err := helpers.Thumbprint(pub)
	if err != nil {
		t.Fatalf("thumbprint request-signing key: %v", err)
	}
	signer, err := helpers.NewEd25519Signer(keyID, priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	return signingFixture{
		signer:   signer,
		resolver: helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{keyID: pub}),
		keyID:    keyID,
		pub:      pub,
	}
}
