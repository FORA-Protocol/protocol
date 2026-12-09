package connect_test

// The issuer the EntitlementService tests call: one stack.Issuer that is the site's
// publisher and its issuer. Beside the issuer's key documents it serves the site's
// fora.json, naming the peer's own EntitlementService as entitlement_endpoint, and the
// SDK's EntitlementService face over a scripted EntitlementIssuer. Beside it, the fixture
// agent's WBA directory, in which the EntitlementService resolves the agent's key. On
// request, a second publisher's site whose fora.json names the issuer's endpoint
// (sharedSite); the fixture agent's Renewer (renewerFor); and the issuer that holds its
// calls on a gate (heldIssuer), with the bounds of the tests that hold one. It sits in a
// file that declares no test (ADR-003 rule 5).

import (
	"context"
	"crypto/ed25519"
	"sync"
	"testing"
	"time"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// entitlementIssuer is the publisher and issuer of the tests. answer and answerStatus
// script what its EntitlementIssuer answers, askedFor lists the agents it was asked
// for, and issued the entitlements it minted for its last answer.
type entitlementIssuer struct {
	*stack.Issuer
	// agent is the fixture agent's WBA directory, or nil when the test chose the
	// EntitlementService's key resolver (newEntitlementIssuerOver).
	agent    *stack.Origin
	mu       sync.Mutex
	issue    func(agent helpers.Host) (*forav1.IssueEntitlementsResponse, error)
	status   func(agent helpers.Host) (*forav1.GetSubscriptionStatusResponse, error)
	agents   []helpers.Host
	minted   []string
	endpoint string
}

// newEntitlementIssuer starts the issuer, publisher.fora.test on port 443, at now. It serves
// on port 443, so the test that takes one does not call t.Parallel. Its EntitlementService
// verifies the agent's signatures with the WBA key resolver, as its doc requires, against
// the fixture agent's WBA directory (agent), so the agent it passes the issuer is that
// directory's host; it names itself as self unless self is given.
func newEntitlementIssuer(t *testing.T, now time.Time, self ...string) *entitlementIssuer {
	t.Helper()
	directory := stack.NewOrigin(t, harness.Named("agent"))
	directory.Directory(helpers.DirectoryDocument(
		[]ed25519.PublicKey{harness.TheAgent(t).Keys.Public}, 0, harness.Wall()))
	keys := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{RootCAs: directory.Trust})
	p := newEntitlementIssuerOver(t, now, keys, self...)
	p.agent = directory
	return p
}

// agentOptions are the fixture agent's client options for the issuer: its trust and
// identity, and, when the fixture serves the agent's directory, its key signing under
// its thumbprint with that directory as its Signature-Agent.
func (p *entitlementIssuer) agentOptions(t *testing.T) []foraconnect.ClientOption {
	t.Helper()
	opts := stack.ClientOptions(t, p.Peer)
	if p.agent != nil {
		agent := harness.TheAgent(t).Keys
		opts = append(opts, foraconnect.WithSigner(stack.SignerUnder(t, agent, stack.Thumbprint(t, agent))),
			foraconnect.WithSignatureAgent(p.agent.URL))
	}
	return opts
}

// agentHost is the fixture agent's host: the host of its directory, which the issuer's
// EntitlementService identifies it by, and so the sub of the entitlements it keeps.
func (p *entitlementIssuer) agentHost(t *testing.T) helpers.Host {
	t.Helper()
	return stack.Host(t, p.agent.Host)
}

// newEntitlementIssuerOver is newEntitlementIssuer with keys as its EntitlementService's
// key resolver.
func newEntitlementIssuerOver(
	t *testing.T, now time.Time, keys helpers.KeyResolver, self ...string,
) *entitlementIssuer {
	t.Helper()
	p := &entitlementIssuer{Issuer: stack.NewIssuer(t, now)}
	named := p.Iss
	if len(self) > 0 {
		named = stack.Host(t, self[0])
	}
	path, handler := foraserver.NewEntitlementServiceHandler(named, p,
		foraserver.WithKeyResolver(keys), foraserver.WithReplayStore(harness.NewReplayStore()))
	p.Serve(harness.Mount(path, handler))
	p.endpoint = p.URL + "/"
	p.Manifest(func() any {
		p.mu.Lock()
		defer p.mu.Unlock()
		return stack.PublisherManifest(p.endpoint)
	})
	return p
}

// ownSite is the key of the record an agent keeps for the issuer's own site: the
// issuer's endpoint, named by its own fora.json.
func (p *entitlementIssuer) ownSite() foraconnect.SiteIssuer {
	return foraconnect.SiteIssuer{Issuer: p.Iss, Publisher: p.Iss}
}

// sharedSite starts a second publisher's site, publisher-b, whose fora.json names the
// issuer's endpoint and lists the issuer as a catalog contributor, so the two sites
// share the issuer. It returns the site and the key of the record an agent keeps for it.
func (p *entitlementIssuer) sharedSite(t *testing.T) (*stack.Origin, foraconnect.SiteIssuer) {
	t.Helper()
	site := stack.NewOrigin(t, harness.Named("publisher-b"))
	site.Manifest(stack.PublisherManifest(p.URL+"/", p.Iss.String()))
	return site, foraconnect.SiteIssuer{Issuer: p.Iss, Publisher: stack.Host(t, site.Host)}
}

// setEndpoint names endpoint as the site's entitlement_endpoint.
func (p *entitlementIssuer) setEndpoint(endpoint string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.endpoint = endpoint
}

// answer scripts IssueEntitlements.
func (p *entitlementIssuer) answer(fn func(agent helpers.Host) (*forav1.IssueEntitlementsResponse, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.issue = fn
}

// issues scripts IssueEntitlements to answer ISSUED with one entitlement for each of
// scopes, granted (Grant) to the agent the EntitlementService asks for, so an agent
// that is not the one asked about keeps none of them.
func (p *entitlementIssuer) issues(t *testing.T, scopes ...string) {
	p.answer(func(agent helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		grants := make([]helpers.Entitlement, len(scopes))
		for i, scope := range scopes {
			grants[i] = p.Grant(agent, scope)
		}
		return &forav1.IssueEntitlementsResponse{
			Status: forav1.IssuanceStatus_ISSUANCE_STATUS_ISSUED, Entitlements: p.mint(t, grants...),
		}, nil
	})
}

// mint mints grants as the issuer's answer does, and keeps them as what it issued
// last (issued).
func (p *entitlementIssuer) mint(t *testing.T, grants ...helpers.Entitlement) []string {
	jwts := make([]string, len(grants))
	for i, e := range grants {
		jwts[i] = p.Mint(t, e)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.minted = jwts
	return jwts
}

// issued is the entitlements the issuer minted for its last answer (mint).
func (p *entitlementIssuer) issued() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.minted...)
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

// entitlementClient is the fixture agent's client of the issuer's endpoint.
func (p *entitlementIssuer) entitlementClient(
	t *testing.T, endpoint string, extra ...foraconnect.ClientOption,
) *foraconnect.EntitlementClient {
	t.Helper()
	opts := append(p.agentOptions(t), extra...)
	c, err := foraconnect.NewEntitlementClient(stack.EntitlementEndpoint(t, endpoint), opts...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// renewerFor is the fixture agent's Renewer, trusting the issuer's peers and at the
// issuer's clock, with its store.
func renewerFor(t *testing.T, issuer *entitlementIssuer, store foraconnect.EntitlementStore,
	extra ...foraconnect.ClientOption,
) *foraconnect.Renewer {
	t.Helper()
	return foraconnect.NewRenewer(foraconnect.RenewerConfig{
		Store: store, Self: issuer.agentHost(t),
		EntitlementKeys: resolvers.NewEntitlementKeyResolver(resolvers.EntitlementKeyResolverOptions{
			WBAKeyResolverOptions: resolvers.WBAKeyResolverOptions{
				RootCAs: issuer.Trust, Now: func() time.Time { return issuerNow },
			},
		}),
		ClientOptions: append(issuer.agentOptions(t), extra...),
		Now:           func() time.Time { return issuerNow },
	})
}

// sharedRenewalJoin is how long a test that holds a renewal gives a caller that has
// read the site's fora.json to join it, and sharedRenewalBound how long it waits for a
// renewal to reach a held issuer before it fails.
const (
	sharedRenewalJoin  = 500 * time.Millisecond
	sharedRenewalBound = 10 * time.Second
)

// heldIssuer is an issuer that issues one entitlement to the agent it is asked for,
// and holds each IssueEntitlements call at the returned gate until the test opens it.
func heldIssuer(t *testing.T) (*entitlementIssuer, *harness.Gate) {
	t.Helper()
	issuer := newEntitlementIssuer(t, issuerNow)
	issuer.issues(t, "news:premium")
	held := harness.NewGate(t)
	issuer.Hold(forav1connect.EntitlementServiceIssueEntitlementsProcedure, held)
	return issuer, held
}

// jwtsOf returns the entitlements rec holds, in order.
func jwtsOf(rec foraconnect.IssuerRecord) []string {
	out := make([]string, len(rec.Entitlements))
	for i, e := range rec.Entitlements {
		out[i] = e.JWT
	}
	return out
}

// issuerNow is the clock of the EntitlementService tests.
var issuerNow = time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC)

// requireCode fails t unless err is a CallError (callErrorFrom) with the Connect code
// want.
func requireCode(t *testing.T, err error, want connectrpc.Code) {
	t.Helper()
	if call := callErrorFrom(t, err); call.Code != want {
		t.Fatalf("err = %v, want a CallError with code %s", err, want)
	}
}
