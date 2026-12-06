package connectserver_test

// The Exchange, the replay stores and the verifying server that the server tests share.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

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
	return connectrpc.NewResponse(&forav1.ResourceResponse{}), nil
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

// serve stands up the SDK-wrapped handler on a peer with the given replay store
// injected.
func (f serverFixture) serve(t *testing.T, replay core.ReplayStore) *harness.Peer {
	t.Helper()
	return serveHandler(t, f.origin, f.resolver, replay)
}

// serveHandler serves origin behind the SDK server face on a peer, with the
// resolver and the replay store, followed by extra server options (e.g. a narrowed
// verify gate).
func serveHandler(
	t *testing.T, origin forav1connect.ExchangeServiceHandler,
	resolver *helpers.StaticKeyResolver, replay core.ReplayStore,
	extra ...foraserver.ServerOption,
) *harness.Peer {
	t.Helper()
	opts := append([]foraserver.ServerOption{
		foraserver.WithKeyResolver(resolver),
		foraserver.WithReplayStore(replay),
	}, extra...)
	path, h := foraserver.NewExchangeServiceHandler(origin, opts...)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	return harness.NewPeer(t, harness.Serving(mux))
}
