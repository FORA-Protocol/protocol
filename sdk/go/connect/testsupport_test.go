package connect_test

// Shared test support for the sdk/go L2 connect suite: code that more than one of
// its files uses, in a file that declares no test (ADR-003 rule 5). It includes the
// clients its tests build (homeClient, agentClient, agentOptions), a Discover that must
// succeed, an in-memory ReplayStore test-double and a timestamp helper, and the fixtures
// the trust-leg table (root_cas_legs_test.go) shares with the tests: fixedEndpoint and
// newSigningFixture. The ReplayStore double implements the SDK's
// injected core.ReplayStore interface — it is an APPLICATION-supplied dependency
// the SDK orchestrates over (the KeyResolver-shaped middle), NOT a mock of the
// code under test. The SDK owns the replay-check control-flow; the app owns the
// store and its TTL policy (ADR-020 §3 / Core Invariant). Relocated verbatim from
// sdk/go/fora on the core/connect split (fora.ReplayStore → core.ReplayStore).

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
	"testing"
	"time"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"

	"google.golang.org/protobuf/types/known/timestamppb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// homeClient builds the agent's client, signing as the fixture, with extra options
// appended. Its home Exchange, https://home.invalid, is never dialled by a test that
// uses it: the verbs it drives route to the Exchange the request names, or are refused
// before anything is sent.
func homeClient(sig signingFixture, extra ...foraconnect.ClientOption) *foraconnect.Client {
	return foraconnect.NewClient("https://home.invalid", agentOptions(sig.signer, extra...)...)
}

// discoverClient is a client for the Exchange at url that signs as the fixture and
// verifies offers against offerKey, with extra options appended: the client a Discover
// is made with.
func discoverClient(
	url string, sig signingFixture, offerKey ed25519.PublicKey, extra ...foraconnect.ClientOption,
) *foraconnect.Client {
	return foraconnect.NewClient(url,
		agentOptions(sig.signer, append([]foraconnect.ClientOption{foraconnect.WithOfferKey(offerKey)}, extra...)...)...)
}

// buyerClient is discoverClient naming the test requester: the client a Discover then
// Execute is made with.
func buyerClient(url string, sig signingFixture, offerKey ed25519.PublicKey) *foraconnect.Client {
	return discoverClient(url, sig, offerKey, foraconnect.WithRequester(testRequester()))
}

// pushFails pushes validPush through a catalog client at url that signs as the fixture,
// with opts appended, and returns the CallError the push must fail with.
func pushFails(t *testing.T, url string, sig signingFixture, opts ...foraconnect.ClientOption) *foraconnect.CallError {
	t.Helper()
	_, err := foraconnect.NewCatalogClient(url, agentOptions(sig.signer, opts...)...).
		PushResources(context.Background(), validPush())
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) {
		t.Fatalf("error = %v, want a CallError", err)
	}
	return cerr
}

// agentOptions signs as signer, naming https://agent.test as its Signature-Agent, with
// extra options appended: the options every signing client in this package's tests is
// built with.
func agentOptions(signer helpers.Signer, extra ...foraconnect.ClientOption) []foraconnect.ClientOption {
	return append([]foraconnect.ClientOption{
		foraconnect.WithSigner(signer), foraconnect.WithSignatureAgent("https://agent.test"),
	}, extra...)
}

// agentClient is homeClient presenting the fixture's agent key, with extra options
// appended: the client a delivery fetch is made with.
func agentClient(sig signingFixture, extra ...foraconnect.ClientOption) *foraconnect.Client {
	return homeClient(sig, append([]foraconnect.ClientOption{foraconnect.WithAgentKey(sig.pub)}, extra...)...)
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
		Exchange: "exchange.test", TenantId: "tenant-1",
		Entries: []*forav1.ResourceEntry{catalogEntry()},
	}
}
