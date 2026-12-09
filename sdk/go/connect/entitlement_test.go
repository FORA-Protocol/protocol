package connect_test

import (
	"crypto/ed25519"
	"errors"
	"net/http"
	"testing"

	connectrpc "connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The tests of this file serve the issuer on port 443, so none calls t.Parallel.

// TestEntitlementServiceIssues: the agent's signed call reaches the issuer's
// EntitlementService, which passes the issuer the agent its signature identifies, and
// the ISSUED answer comes back with the entitlements, stamped with the protocol
// version on a copy: the issuer's own message, which it may give every request, is
// left as it was.
func TestEntitlementServiceIssues(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	jwt := issuer.Mint(t, issuer.Grant(issuer.agentHost(t), "news:premium"))
	shared := &forav1.IssueEntitlementsResponse{
		Status: forav1.IssuanceStatus_ISSUANCE_STATUS_ISSUED, Entitlements: []string{jwt},
	}
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) { return shared, nil })
	res, err := issuer.entitlementClient(t, issuer.URL+"/").IssueEntitlements(t.Context())
	if err != nil {
		t.Fatalf("IssueEntitlements: %v", err)
	}
	if len(res.GetEntitlements()) != 1 || res.GetEntitlements()[0] != jwt || res.GetVer() != helpers.ProtocolVersion {
		t.Fatalf("response %v, want the entitlement and ver %s", res, helpers.ProtocolVersion)
	}
	if shared.GetVer() != "" {
		t.Fatalf("the issuer's own message was stamped with ver %q", shared.GetVer())
	}
	if got := issuer.askedFor(); len(got) != 1 || got[0] != issuer.agentHost(t) {
		t.Fatalf("the issuer was asked for %v, want the signing agent %s", got, issuer.agentHost(t))
	}
}

// TestEntitlementServiceIdentifiesTheAgentByItsDirectory: wired as documented, with the
// WBA key resolver, the face verifies the agent's signature against the directory its
// Signature-Agent names and passes the issuer that directory's host. The agent's key
// under a Signature-Agent that names another host, whose directory does not list the
// key, is refused as unauthenticated, and the issuer is not asked.
func TestEntitlementServiceIdentifiesTheAgentByItsDirectory(t *testing.T) {
	now := harness.Wall()
	agent := harness.TheAgent(t).Keys
	kid := stack.Thumbprint(t, agent)
	directory := stack.NewOrigin(t, harness.Named("agent"))
	directory.Directory(helpers.DirectoryDocument([]ed25519.PublicKey{agent.Public}, 0, now))
	other := stack.NewOrigin(t, harness.Named("exchange"))
	other.Directory(helpers.DirectoryDocument([]ed25519.PublicKey{harness.Key(t, "other-agent").Public}, 0, now))
	keys := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{RootCAs: directory.Trust})
	issuer := newEntitlementIssuerOver(t, issuerNow, keys)
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		return &forav1.IssueEntitlementsResponse{Status: forav1.IssuanceStatus_ISSUANCE_STATUS_PENDING}, nil
	})
	signer := foraconnect.WithSigner(stack.SignerUnder(t, agent, kid))
	_, err := issuer.entitlementClient(t, issuer.URL+"/", signer,
		foraconnect.WithSignatureAgent(other.URL)).IssueEntitlements(t.Context())
	requireCode(t, err, connectrpc.CodeUnauthenticated)
	if got := issuer.askedFor(); len(got) != 0 {
		t.Fatalf("the issuer was asked for %v on a signature the named directory does not list", got)
	}
	if _, err := issuer.entitlementClient(t, issuer.URL+"/", signer,
		foraconnect.WithSignatureAgent(directory.URL)).IssueEntitlements(t.Context()); err != nil {
		t.Fatalf("IssueEntitlements: %v", err)
	}
	if got := issuer.askedFor(); len(got) != 1 || got[0] != stack.Host(t, directory.Host) {
		t.Fatalf("the issuer was asked for %v, want the directory's host %s", got, directory.Host)
	}
}

// TestEntitlementServiceEnrollment: an enroll_uri on the endpoint's origin reaches the
// agent, and one on another origin is refused before the agent can show it.
func TestEntitlementServiceEnrollment(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	for _, c := range []struct {
		name, uri, want string
	}{
		{"on the endpoint's origin", "https://publisher.fora.test/enroll?c=1", ""},
		{"on another origin", "https://exchange.fora.test/enroll?c=1", "enroll_uri_off_origin"},
	} {
		issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
			return &forav1.IssueEntitlementsResponse{
				Status:     forav1.IssuanceStatus_ISSUANCE_STATUS_ENROLLMENT_REQUIRED,
				Enrollment: &forav1.Enrollment{EnrollUri: c.uri, UserCode: "ABCD-1234"},
			}, nil
		})
		res, err := issuer.entitlementClient(t, issuer.URL+"/").IssueEntitlements(t.Context())
		if c.want != "" {
			_ = stack.Refused(t, err, c.want)
			continue
		}
		if err != nil || res.GetEnrollment().GetUserCode() != "ABCD-1234" {
			t.Fatalf("%s: %v, %v; want the enrollment", c.name, res, err)
		}
	}
}

// TestEntitlementServiceStatus: GetSubscriptionStatus returns the subscriptions, keeps
// a manage_uri on the endpoint's origin and drops one on another. The answer carries
// the protocol version, stamped on a copy of the issuer's message.
func TestEntitlementServiceStatus(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	var shared *forav1.GetSubscriptionStatusResponse
	issuer.answerStatus(func(helpers.Host) (*forav1.GetSubscriptionStatusResponse, error) {
		shared = &forav1.GetSubscriptionStatusResponse{Subscriptions: []*forav1.Subscription{
			{
				Reference: "s1", Status: forav1.SubscriptionStatus_SUBSCRIPTION_STATUS_ACTIVE,
				ManageUri: proto.String("https://publisher.fora.test/manage"),
			},
			{
				Reference: "s2", Status: forav1.SubscriptionStatus_SUBSCRIPTION_STATUS_ENDING,
				ManageUri: proto.String("https://exchange.fora.test/manage"),
			},
		}}
		return shared, nil
	})
	res, err := issuer.entitlementClient(t, issuer.URL+"/").GetSubscriptionStatus(t.Context())
	if err != nil {
		t.Fatalf("GetSubscriptionStatus: %v", err)
	}
	subs := res.GetSubscriptions()
	if len(subs) != 2 || subs[0].ManageUri == nil || subs[1].ManageUri != nil {
		t.Fatalf("subscriptions %v, want the on-origin manage_uri kept and the other dropped", subs)
	}
	if res.GetVer() != helpers.ProtocolVersion || shared.GetVer() != "" {
		t.Fatalf("ver %q, and %q on the issuer's message; want %s on the answer alone",
			res.GetVer(), shared.GetVer(), helpers.ProtocolVersion)
	}
}

// TestEntitlementServiceRefusals: the face refuses a request whose issuer field names
// another issuer as invalid_argument, with an ErrorDetail of the service, and one signed
// by a key other than the agent's as unauthenticated, without asking the issuer; a
// refusal the issuer returns reaches the agent with its code.
func TestEntitlementServiceRefusals(t *testing.T) {
	other := newEntitlementIssuer(t, issuerNow, "exchange.fora.test")
	_, err := other.entitlementClient(t, other.URL+"/").IssueEntitlements(t.Context())
	requireCode(t, err, connectrpc.CodeInvalidArgument)
	if d := callErrorFrom(t, err).Detail; d.GetDomain() != "fora.v1.EntitlementService" {
		t.Fatalf("detail %v, want one whose domain is the service", d)
	}
	if len(other.askedFor()) != 0 {
		t.Fatal("the issuer was asked for a request addressed to another issuer")
	}
	other.Close()

	issuer := newEntitlementIssuer(t, issuerNow)
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		return nil, connectrpc.NewError(connectrpc.CodePermissionDenied, errors.New("not entitled"))
	})
	stranger := issuer.entitlementClient(t, issuer.URL+"/",
		foraconnect.WithSigner(stack.SignerUnder(t, harness.Key(t, "stranger"), harness.AgentKeyID)))
	_, err = stranger.IssueEntitlements(t.Context())
	requireCode(t, err, connectrpc.CodeUnauthenticated)
	if len(issuer.askedFor()) != 0 {
		t.Fatal("the issuer was asked for a request whose signature did not verify")
	}
	_, err = issuer.entitlementClient(t, issuer.URL+"/").IssueEntitlements(t.Context())
	requireCode(t, err, connectrpc.CodePermissionDenied)
}

// TestEntitlementServiceNeedsADirectoryKeyResolver: the agent's identity is the host of
// the directory its Signature-Agent names only when its key came from that directory, so
// the face takes the agents' directory key resolver as its one key source. It is not
// built without one, nor with a second key source from the options, which the static
// resolver below would be.
func TestEntitlementServiceNeedsADirectoryKeyResolver(t *testing.T) {
	agent := harness.TheAgent(t)
	static := helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{agent.KeyID: agent.Keys.Public})
	agents := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{})
	replay := foraserver.WithReplayStore(harness.NewReplayStore())
	issuer := stack.Host(t, "publisher.fora.test")
	for name, build := range map[string]func(){
		"no directory key resolver": func() { foraserver.NewEntitlementServiceHandler(issuer, nil, nil, replay) },
		"WithKeyResolver": func() {
			foraserver.NewEntitlementServiceHandler(issuer, nil, agents, replay, foraserver.WithKeyResolver(static))
		},
		"WithRequestKeyResolver": func() {
			foraserver.NewEntitlementServiceHandler(issuer, nil, agents, replay, foraserver.WithRequestKeyResolver(
				func(*http.Request, []byte) helpers.KeyResolver { return static }))
		},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("the EntitlementService was built without the agents' directory key resolver as its one key source")
				}
			}()
			build()
		})
	}
}

// TestNewEntitlementClientRefusesNoEndpoint: the zero endpoint names no issuer host,
// so no client is built for it, and nothing is sent.
func TestNewEntitlementClientRefusesNoEndpoint(t *testing.T) {
	t.Parallel()
	c, err := foraconnect.NewEntitlementClient(helpers.EntitlementEndpoint{})
	wantCallError(t, err, foraconnect.CallMalformed)
	if c != nil {
		t.Fatal("NewEntitlementClient built a client for the zero endpoint")
	}
}

// TestEntitlementClientKeepsTheGuard: an entitlement endpoint is a host a publisher
// named, so the client dials it through the SDK's SSRF guard, which refuses a name that
// resolves to a reserved address before anything is sent.
func TestEntitlementClientKeepsTheGuard(t *testing.T) {
	t.Parallel()
	endpoint := stack.EntitlementEndpoint(t, "https://"+harness.ReservedHost(t, "metadata")+"/")
	c, err := foraconnect.NewEntitlementClient(endpoint, foraconnect.WithSigner(stack.AgentSigner(t)),
		foraconnect.WithSignatureAgent(harness.TheAgent(t).DirectoryURL))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.IssueEntitlements(t.Context())
	stack.RequireGuardRefusal(t, err, nil, "address_refused")
}
