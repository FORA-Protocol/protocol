package connect

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// EntitlementClient is the agent's Connect client for an issuer's EntitlementService,
// at the entitlement_endpoint a publisher's fora.json names (resolvers.DiscoverIssuer).
// It signs each call with the agent's key, as every client of this package does: the
// request signature is the identity, and neither call names scopes. It shares the
// exchange client's plumbing, so it signs, correlates and validates on the same terms.
type EntitlementClient struct {
	rpc      forav1connect.EntitlementServiceClient
	endpoint string
	issuer   string
}

// NewEntitlementClient builds an EntitlementClient against endpoint, an https URL. The
// issuer each call names as its recipient is the endpoint's host. Pass the agent's
// signer and signature agent (WithSigner, WithSignatureAgent), and WithRootCAs or a
// client of your own as for any client of this package.
func NewEntitlementClient(endpoint string, opts ...ClientOption) *EntitlementClient {
	cfg := resolvedConfig(opts...)
	httpClient, connectOpts, _ := plumbing(cfg)
	issuer := ""
	if u, err := url.Parse(endpoint); err == nil {
		issuer = u.Host
	}
	return &EntitlementClient{
		rpc:      forav1connect.NewEntitlementServiceClient(httpClient, endpoint, connectOpts...),
		endpoint: endpoint,
		issuer:   issuer,
	}
}

// reasonEnrollOffOrigin is the refusal of an enrollment whose enroll_uri is not on
// the endpoint's origin.
const reasonEnrollOffOrigin = "enroll_uri_off_origin"

// IssueEntitlements asks the issuer for the entitlements its system of record grants
// the agent this client signs as. The answer is returned as the issuer sent it, with
// one check: an enroll_uri that is not on the endpoint's origin is refused, with the
// reason enroll_uri_off_origin, so the agent shows its human nothing from another
// origin. The caller checks each entitlement before it keeps one
// (helpers.CheckReceivedEntitlement); Renewer does both.
func (c *EntitlementClient) IssueEntitlements(ctx context.Context) (*forav1.IssueEntitlementsResponse, error) {
	const op = "issue entitlements"
	prepare := func(sent *forav1.IssueEntitlementsRequest) error {
		stampVer(&sent.Ver)
		sent.Issuer = c.issuer
		return requireIssuer(op, sent.Issuer)
	}
	res, err := sendConfigured(ctx, configuredCall[forav1.IssueEntitlementsRequest, forav1.IssueEntitlementsResponse]{
		verb: newVerb(op, prepare),
		send: c.rpc.IssueEntitlements,
	}, &forav1.IssueEntitlementsRequest{})
	if err != nil {
		return nil, err
	}
	if e := res.GetEnrollment(); e != nil && !helpers.OnOrigin(c.endpoint, e.GetEnrollUri()) {
		return nil, refused(op, reasonEnrollOffOrigin,
			fmt.Errorf("enroll_uri is not on the origin of %s", c.endpoint))
	}
	return res, nil
}

// GetSubscriptionStatus asks the issuer for the agent's subscriptions. A manage_uri
// that is not on the endpoint's origin is dropped from its subscription, so the agent
// shows its human nothing from another origin; the rest is returned as the issuer sent
// it.
func (c *EntitlementClient) GetSubscriptionStatus(ctx context.Context) (*forav1.GetSubscriptionStatusResponse, error) {
	const op = "get subscription status"
	prepare := func(sent *forav1.GetSubscriptionStatusRequest) error {
		stampVer(&sent.Ver)
		sent.Issuer = c.issuer
		return requireIssuer(op, sent.Issuer)
	}
	res, err := sendConfigured(ctx,
		configuredCall[forav1.GetSubscriptionStatusRequest, forav1.GetSubscriptionStatusResponse]{
			verb: newVerb(op, prepare),
			send: c.rpc.GetSubscriptionStatus,
		}, &forav1.GetSubscriptionStatusRequest{})
	if err != nil {
		return nil, err
	}
	for _, s := range res.GetSubscriptions() {
		if s.ManageUri != nil && !helpers.OnOrigin(c.endpoint, s.GetManageUri()) {
			s.ManageUri = nil
		}
	}
	return res, nil
}

// requireIssuer refuses a call whose endpoint names no host the recipient field can
// carry, before anything is signed or sent.
func requireIssuer(op, issuer string) error {
	if !helpers.IsBareDomain(issuer) {
		return notSent(op, errors.New("the entitlement endpoint names no issuer host"))
	}
	return nil
}
