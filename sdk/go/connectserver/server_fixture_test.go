package connectserver_test

// The Exchange, the replay stores and the verifying server that the server tests share.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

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
	verified, err := stack.RequireVerified(ctx)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.hits++
	e.verified = append(e.verified, *verified)
	e.mu.Unlock()
	return stack.Discovery(), nil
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

// capturedReject records each error the gate observer receives, in order.
type capturedReject struct {
	mu   sync.Mutex
	errs []error
}

func (c *capturedReject) observe(_ *http.Request, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.errs = append(c.errs, err)
}

func (c *capturedReject) last() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.errs) == 0 {
		return nil
	}
	return c.errs[len(c.errs)-1]
}

// rejectBodyOf is the decoded body the writer gives the refusal err under code.
func rejectBodyOf(t *testing.T, code connectrpc.Code, err error) map[string]any {
	t.Helper()
	_, body := rejectAnswerOf(t, code, err)
	return body
}

// rejectAnswerOf is the header the writer sends with its answer to the refusal err under
// code, as it stood when the status was written, and the decoded body.
func rejectAnswerOf(t *testing.T, code connectrpc.Code, err error) (http.Header, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	foraserver.WriteReject(rec, code, err)
	sent := rec.Result()
	defer func() { _ = sent.Body.Close() }()
	return sent.Header, answerIn(t, rec.Body.Bytes())
}

// answerIn decodes the body of a refusal, a Connect error.
func answerIn(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var answer map[string]any
	if err := json.Unmarshal(body, &answer); err != nil {
		t.Fatalf("the answer %q is not a Connect error: %v", body, err)
	}
	return answer
}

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
	signer, keyID, resolver := stack.SignerWithResolver(t, k)
	return serverFixture{signer: signer, keyID: keyID, resolver: resolver, origin: &echoExchange{}}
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
// resolver and the replay store, followed by extra server options (e.g. a request
// key resolver).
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
	return harness.NewPeer(t, harness.ServingAt(path, h))
}
