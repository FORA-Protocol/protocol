package connectserver_test

// Integration suite for the sdk/go L2 low-tier SERVER face (connectserver):
// the verify http-seam wrapper around a generated Connect handler + the injected
// ReplayStore replay check + the OUTERMOST request-id stamp that must survive the
// reject path. The server handler + options live in sdk/go/connectserver; the client
// that drives the closed round-trip lives in sdk/go/connect.
//
// TESTING DOCTRINE: these tests drive behavior through the OUTERMOST public
// surface — a real Connect handler wrapped by the SDK server face, served over
// real HTTP (a peer of the harness), hit by a real Connect client. Assertions come back
// through that same surface (the connect.Code and the response headers). The
// transport is never mocked; the only injected app dependencies are the L1
// KeyResolver and an in-memory ReplayStore double.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
	"testing"
	"time"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ---------------------------------------------------------------------------
// Test doubles / factories.
// ---------------------------------------------------------------------------

// echoExchange is the origin service behind the SDK server face. recordHit lets a
// test prove the handler never runs on a rejected request (the side effect that
// MUST be absent on the negative path).
type echoExchange struct {
	forav1connect.UnimplementedExchangeServiceHandler
	mu   sync.Mutex
	hits int
	// verified records the verified signature each business call ran under, as
	// the handler read it from its context.
	verified []helpers.VerifiedRequest
}

func (e *echoExchange) DiscoverResources(
	ctx context.Context, _ *connectrpc.Request[forav1.ResourceQuery],
) (*connectrpc.Response[forav1.ResourceResponse], error) {
	// Like a real platform handler: no verified signature in context → typed
	// Unauthenticated BEFORE any side effect (hits counts business effects only).
	if helpers.FromContext(ctx) == nil {
		return nil, connectrpc.NewError(connectrpc.CodeUnauthenticated, errors.New("origin: unverified caller"))
	}
	e.mu.Lock()
	e.hits++
	e.verified = append(e.verified, *helpers.FromContext(ctx))
	e.mu.Unlock()
	return connectrpc.NewResponse(&forav1.ResourceResponse{Exchange: vectorio.ExchangeHost}), nil
}

// verifiedCalls is the verified signature of each business call so far, in order.
func (e *echoExchange) verifiedCalls() []helpers.VerifiedRequest {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]helpers.VerifiedRequest(nil), e.verified...)
}

func (e *echoExchange) hitCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.hits
}

// countingReplayStore is an in-memory ReplayStore double whose first SeenOrAdd per
// nonce returns false (new) and every subsequent one returns true (replay). It is
// an injected app dependency, not a mock of the SDK; the SDK decides WHEN to call
// it in fail-closed verification.
type countingReplayStore struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

func newCountingReplayStore() *countingReplayStore {
	return &countingReplayStore{seen: map[string]struct{}{}}
}

func (c *countingReplayStore) Seen(_ context.Context, nonce string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.seen[nonce]
	return ok, nil
}

func (c *countingReplayStore) SeenOrAdd(_ context.Context, nonce string, _ time.Duration) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.seen[nonce]; ok {
		return true, nil
	}
	c.seen[nonce] = struct{}{}
	return false, nil
}

var _ core.ReplayStore = (*countingReplayStore)(nil)

// alwaysReplayStore reports EVERY nonce as already seen — it forces the replay
// rejection path on the first request, so the test does not depend on the client
// minting a stable nonce across two calls.
type alwaysReplayStore struct{}

func (alwaysReplayStore) Seen(context.Context, string) (bool, error) {
	return true, nil
}

func (alwaysReplayStore) SeenOrAdd(context.Context, string, time.Duration) (bool, error) {
	return true, nil
}

var _ core.ReplayStore = alwaysReplayStore{}

// serverFixture wires a signing keypair, its resolver, and the echo origin behind
// the SDK server face.
type serverFixture struct {
	signer   helpers.Signer
	keyID    string
	resolver *helpers.StaticKeyResolver
	origin   *echoExchange
}

func newServerFixture(t *testing.T) serverFixture {
	t.Helper()
	return newServerFixtureOf(t, "server-verify")
}

// newStrangerFixture is a fixture whose key the other fixtures' resolvers do not know.
func newStrangerFixture(t *testing.T) serverFixture {
	t.Helper()
	return newServerFixtureOf(t, "stranger")
}

func newServerFixtureOf(t *testing.T, keyName string) serverFixture {
	t.Helper()
	k := harness.Key(t, keyName)
	signer, keyID := stack.Signer(t, k)
	pub := k.Public
	return serverFixture{
		signer:   signer,
		keyID:    keyID,
		resolver: helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{keyID: pub}),
		origin:   &echoExchange{},
	}
}

// clientOptions are the options of a client of peer that signs with f's key as the test
// agent, followed by extra.
func (f serverFixture) clientOptions(
	peer *harness.Peer, extra ...foraconnect.ClientOption,
) []foraconnect.ClientOption {
	return append([]foraconnect.ClientOption{
		foraconnect.WithRootCAs(peer.Trust),
		foraconnect.WithSigner(f.signer), foraconnect.WithSignatureAgent(harness.AgentDirectory),
	}, extra...)
}

// client is the client of peer that signs with f's key, followed by extra.
func (f serverFixture) client(
	peer *harness.Peer, extra ...foraconnect.ClientOption,
) *foraconnect.Client {
	return foraconnect.NewClient(peer.URL, f.clientOptions(peer, extra...)...)
}

// unsignedClient is a client of peer that trusts it and signs nothing.
func unsignedClient(peer *harness.Peer) *foraconnect.Client {
	return foraconnect.NewClient(peer.URL, foraconnect.WithRootCAs(peer.Trust))
}

// offerExchange is an origin that returns a single genuinely-signed offer from
// Discover and a fixed response from Execute — used by the two-call replay test so
// the client can obtain a real VerifiedOffer to Execute twice.
type offerExchange struct {
	forav1connect.UnimplementedExchangeServiceHandler
	offer *forav1.Offer
}

func (o *offerExchange) DiscoverResources(
	_ context.Context, _ *connectrpc.Request[forav1.ResourceQuery],
) (*connectrpc.Response[forav1.ResourceResponse], error) {
	return connectrpc.NewResponse(&forav1.ResourceResponse{Exchange: vectorio.ExchangeHost, Offers: []*forav1.Offer{o.offer}}), nil
}

func (o *offerExchange) ExecuteTransaction(
	_ context.Context, _ *connectrpc.Request[forav1.TransactionRequest],
) (*connectrpc.Response[forav1.TransactionResponse], error) {
	return connectrpc.NewResponse(&forav1.TransactionResponse{Ver: helpers.ProtocolVersion}), nil
}

// serve stands up the SDK-wrapped handler on a peer with the given replay store
// injected.
func (f serverFixture) serve(t *testing.T, replay core.ReplayStore) *harness.Peer {
	t.Helper()
	return serveHandler(t, f.origin, f.resolver, replay)
}

// ---------------------------------------------------------------------------
// 5. Server interceptor order + replay.
// ---------------------------------------------------------------------------

// TestServerVerify_RejectsReplayViaInjectedStore pins that the verify face calls
// the INJECTED ReplayStore.SeenOrAdd as part of fail-closed verification and
// rejects a replayed request with connect.CodeUnauthenticated — and the origin
// handler never runs (the side effect that MUST be absent). The store reporting
// "seen" forces the replay branch deterministically on a properly-signed request.
func TestServerVerify_RejectsReplayViaInjectedStore(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	srv := f.serve(t, alwaysReplayStore{}) // every nonce is a replay

	_, err := f.client(srv).Discover(context.Background(), stack.ValidQuery())
	if err == nil {
		t.Fatal("a replayed request must be rejected by the verify face")
	}
	if got := connectrpc.CodeOf(err); got != connectrpc.CodeUnauthenticated {
		t.Fatalf("replay: want CodeUnauthenticated, got %v (err=%v)", got, err)
	}
	if f.origin.hitCount() != 0 {
		t.Fatalf("origin handler must NOT run on a rejected replay, ran %d times", f.origin.hitCount())
	}
}

// TestServerVerify_ReExecuteWithSameKeyAndWindowPassesGate pins the two-call
// contract through the real client→server path: the client discovers a genuinely
// signed offer, obtains an SDK-minted VerifiedOffer, and Executes it twice reusing
// the SAME idempotency key and signing window. Each Execute is a new signing
// attempt with a fresh RFC 9421 nonce, so both pass the transport gate; the
// handler owns dedup on the idempotency key. Resending the exact signed bytes is
// still a replay (TestSigningTransport_NonceMakesIdenticalRequestsUnique).
func TestServerVerify_ReExecuteWithSameKeyAndWindowPassesGate(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	off := signedOffer(t)
	replay := newCountingReplayStore()
	srv := serveHandler(t, &offerExchange{offer: off.offer}, f.resolver, replay)
	// The server checks freshness against the wall clock, so the signing window reads it.
	now := harness.Wall()

	client := f.client(srv,
		foraconnect.WithSignWindow(core.ClockWindow(func() time.Time { return now }, 5*time.Minute)),
		foraconnect.WithOfferKey(vectorio.ExchangeHost, off.exchangePub),
		// A purchase carries a detached acceptance covering the requester, so a
		// client that has not been told who it is cannot buy.
		foraconnect.WithRequester(harness.Requester()),
	)
	res, err := client.Discover(context.Background(), stack.ValidQuery())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(res.Verified()) != 1 {
		t.Fatalf("want 1 verified offer to Execute, got %d", len(res.Verified()))
	}
	verified := res.Verified()[0]

	// The fixed key pins the body and the fixed window pins created/expires, so
	// only the nonce tells the two signatures apart.
	for i := range 2 {
		if _, err := client.Execute(
			context.Background(),
			verified,
			foraconnect.WithIdempotencyKey("fixed-key"),
		); err != nil {
			t.Fatalf("Execute %d must pass the transport gate: %v", i+1, err)
		}
	}
}

// TestServerVerify_RequestIDStampedOnRejectPath pins the amended interceptor
// order — request-id is OUTERMOST of the server face, so an auth-rejection
// response still carries the stamped X-Request-ID (reject-path log correlation
// must not regress). A replayed (rejected) request must come back with a
// non-empty X-Request-ID response header. The header is read off the refusal the
// client returns, which holds the header fields of the peer's error answer; the
// request is properly signed yet rejected on replay.
func TestServerVerify_RequestIDStampedOnRejectPath(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	srv := f.serve(t, alwaysReplayStore{})

	_, err := f.client(srv).Discover(context.Background(), stack.ValidQuery())
	if err == nil {
		t.Fatal("replay must be rejected")
	}
	if got := connectrpc.CodeOf(err); got != connectrpc.CodeUnauthenticated {
		t.Fatalf("replay: want CodeUnauthenticated, got %v", got)
	}
	var refusal *foraconnect.CallError
	if !errors.As(err, &refusal) {
		t.Fatalf("the refusal is no *CallError: %v", err)
	}
	if refusal.Header.Get("X-Request-ID") == "" {
		t.Fatal("reject path must carry a stamped X-Request-ID (request-id is OUTERMOST)")
	}
}

// ---------------------------------------------------------------------------
// Helpers shared by the two-call replay test.
// ---------------------------------------------------------------------------

type serverOffer struct {
	exchangePub ed25519.PublicKey
	offer       *forav1.Offer
}

func signedOffer(t *testing.T) serverOffer {
	t.Helper()
	exPriv, exPub := harness.Key(t, "server-verify-exchange").Pair()
	o := &forav1.Offer{
		OfferId:   "offer-1",
		Exchange:  vectorio.ExchangeHost,
		ExpiresAt: timestamppb.New(harness.Wall().Add(time.Hour)),
		Pricing:   &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FLAT, Rate: "0.05", Currency: "USD"},
		Terms:     []*forav1.LicenseTerm{{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED}},
	}
	sig, err := helpers.SignOffer(exPriv, o)
	if err != nil {
		t.Fatalf("sign offer: %v", err)
	}
	o.Signature = sig
	o.SignatureAlgorithm = helpers.OfferSignatureAlgorithm
	return serverOffer{exchangePub: exPub, offer: o}
}
