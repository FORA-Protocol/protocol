package connect_test

// The issuer the EntitlementService tests call: one peer on port 443 that is the site's
// publisher and its issuer. It serves the site's fora.json, naming the peer's own
// EntitlementService as entitlement_endpoint, the SDK's EntitlementService face over a
// scripted EntitlementIssuer, the issuer's entitlement key directory and its revocation
// list. It sits in a file that declares no test (ADR-003 rule 5).

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
	"testing"
	"time"

	connectrpc "connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// entitlementIssuer is the publisher and issuer of the tests. Script sets what its
// EntitlementIssuer answers, and Agents lists the agents it was asked for.
type entitlementIssuer struct {
	*harness.Peer
	host     helpers.Host
	key      harness.KeyPair
	now      time.Time
	mu       sync.Mutex
	issue    func(agent helpers.Host) (*forav1.IssueEntitlementsResponse, error)
	status   func(agent helpers.Host) (*forav1.GetSubscriptionStatusResponse, error)
	agents   []helpers.Host
	manifest map[string]any
}

// newEntitlementIssuer starts the issuer, publisher.fora.test on port 443, at now. It serves
// on port 443, so the test that takes one does not call t.Parallel. Its EntitlementService
// verifies the fixture agent's signatures with a static key resolver; it names itself
// as self unless self is given.
func newEntitlementIssuer(t *testing.T, now time.Time, self ...string) *entitlementIssuer {
	t.Helper()
	p := &entitlementIssuer{
		Peer: harness.NewPeer(t, harness.Named("publisher"), harness.OnPort443()),
		key:  harness.Key(t, "publisher-entitlements"), now: now,
	}
	p.host = mustHost(t, p.Host)
	named := p.host
	if len(self) > 0 {
		named = mustHost(t, self[0])
	}
	agent := harness.TheAgent(t)
	resolver := helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{agent.KeyID: agent.Keys.Public})
	path, handler := foraserver.NewEntitlementServiceHandler(named, p,
		foraserver.WithKeyResolver(resolver), foraserver.WithReplayStore(harness.NewReplayStore()))
	p.Serve(harness.Mount(path, handler))
	p.manifest = stack.ManifestDoc("", map[string]any{"entitlement_endpoint": p.URL + "/"})
	p.RouteFunc(helpers.WellKnownPath, func(harness.Request) harness.Answer { return harness.JSON(p.manifestDoc()) })
	kid := stack.Thumbprint(t, p.key)
	jwk := harness.JWK(p.key.Public, now.Add(-time.Hour), now.Add(48*time.Hour))
	jwk.Kid = &kid
	p.Route(resolvers.EntitlementKeyDirectoryPath, harness.Bytes(harness.ProtoJSON(&forav1.EntitlementKeyDirectory{
		Keys: []*forav1.JsonWebKey{jwk}, RevocationUrl: p.URL + "/revocations",
	})).WithHeader("Content-Type", resolvers.EntitlementKeyDirectoryMediaType))
	p.Route("/revocations", harness.Bytes(harness.ProtoJSON(&forav1.KeyRevocationList{AsOf: timestamppb.New(now)})).
		WithHeader("Content-Type", "application/json"))
	return p
}

func (p *entitlementIssuer) manifestDoc() map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.manifest
}

// setEndpoint names endpoint as the site's entitlement_endpoint.
func (p *entitlementIssuer) setEndpoint(endpoint string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.manifest = stack.ManifestDoc("", map[string]any{"entitlement_endpoint": endpoint})
}

// answer scripts IssueEntitlements.
func (p *entitlementIssuer) answer(fn func(agent helpers.Host) (*forav1.IssueEntitlementsResponse, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.issue = fn
}

// issues scripts IssueEntitlements to answer ISSUED with jwts.
func (p *entitlementIssuer) issues(jwts ...string) {
	p.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		return &forav1.IssueEntitlementsResponse{
			Status: forav1.IssuanceStatus_ISSUANCE_STATUS_ISSUED, Entitlements: jwts,
		}, nil
	})
}

// answerStatus scripts GetSubscriptionStatus.
func (p *entitlementIssuer) answerStatus(fn func(agent helpers.Host) (*forav1.GetSubscriptionStatusResponse, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status = fn
}

// IssueEntitlements is the scripted EntitlementIssuer.
func (p *entitlementIssuer) IssueEntitlements(
	_ context.Context, agent helpers.Host,
) (*forav1.IssueEntitlementsResponse, error) {
	p.mu.Lock()
	p.agents = append(p.agents, agent)
	fn := p.issue
	p.mu.Unlock()
	return fn(agent)
}

// GetSubscriptionStatus is the scripted EntitlementIssuer.
func (p *entitlementIssuer) GetSubscriptionStatus(
	_ context.Context, agent helpers.Host,
) (*forav1.GetSubscriptionStatusResponse, error) {
	p.mu.Lock()
	p.agents = append(p.agents, agent)
	fn := p.status
	p.mu.Unlock()
	return fn(agent)
}

// askedFor returns the agents the issuer was asked for, in order.
func (p *entitlementIssuer) askedFor() []helpers.Host {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]helpers.Host(nil), p.agents...)
}

// mint signs an entitlement from this issuer for sub, granting scopes, issued an hour
// before now and expiring a day after.
func (p *entitlementIssuer) mint(t *testing.T, sub helpers.Host, scopes ...string) string {
	t.Helper()
	key := helpers.EntitlementSigningKey{Signer: p.key.Private, NotAfter: p.now.Add(48 * time.Hour)}
	jwt, err := helpers.MintEntitlement(key,
		helpers.Entitlement{
			Issuer: p.host, Subject: sub, Scopes: scopes, IssuedAt: p.now.Add(-time.Hour),
			ExpiresAt: p.now.Add(23 * time.Hour),
		})
	if err != nil {
		t.Fatal(err)
	}
	return jwt
}

// entitlementClient is the fixture agent's client of the issuer's endpoint.
func (p *entitlementIssuer) entitlementClient(
	t *testing.T, endpoint string, extra ...foraconnect.ClientOption,
) *foraconnect.EntitlementClient {
	t.Helper()
	e, err := helpers.ParseEntitlementEndpoint(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	c, err := foraconnect.NewEntitlementClient(e, append(stack.ClientOptions(t, p.Peer), extra...)...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// mustHost parses a host of the peer network.
func mustHost(t *testing.T, s string) helpers.Host {
	t.Helper()
	h, err := helpers.ParseHost(s)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// agentHost is the fixture agent's host, the sub of the entitlements it keeps.
func agentHost(t *testing.T) helpers.Host { return mustHost(t, harness.AgentHost) }

// issuerNow is the clock of the EntitlementService tests.
var issuerNow = time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC)

// requireCode fails t unless err is a CallError with the Connect code want.
func requireCode(t *testing.T, err error, want connectrpc.Code) {
	t.Helper()
	var call *foraconnect.CallError
	if !errors.As(err, &call) || call.Code != want {
		t.Fatalf("err = %v, want a CallError with code %s", err, want)
	}
}
