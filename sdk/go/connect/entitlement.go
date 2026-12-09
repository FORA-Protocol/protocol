package connect

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// EntitlementClient is the agent's Connect client for an issuer's EntitlementService,
// at the entitlement_endpoint a publisher's fora.json names (resolvers.DiscoverIssuer).
// It signs each call with the agent's key, as every client of this package does: the
// request signature is the identity, and neither call names scopes. It signs,
// correlates and validates on the same terms as the exchange client's offer-derived
// calls, over the same leg.
type EntitlementClient struct {
	rpc      forav1connect.EntitlementServiceClient
	endpoint helpers.EntitlementEndpoint
}

// NewEntitlementClient builds an EntitlementClient against endpoint, which
// resolvers.DiscoverIssuer finds in a site's fora.json (helpers.IssuerEndpoint). The
// issuer each call names as its recipient is the endpoint's host. A zero endpoint names
// no host, and is refused as malformed before anything is built. Pass the agent's
// signer and signature agent (WithSigner, WithSignatureAgent).
//
// The endpoint is a host a publisher named, so the calls go over the leg an
// offer-derived call takes, never the home leg: the SDK's SSRF-guarded transport, over
// WithGuardedBaseTransport's base when one is set and with WithRootCAs's pool as its
// roots, or the caller's own WithPeerTransport in its place, with no cookie jar. Each
// call is bounded by WithHTTPClient's Timeout when it sets one, else by
// DefaultCallTimeout; nothing else of WithHTTPClient reaches this leg.
func NewEntitlementClient(endpoint helpers.EntitlementEndpoint, opts ...ClientOption) (*EntitlementClient, error) {
	if endpoint.IsZero() {
		return nil, malformed("entitlement client", errors.New("the entitlement endpoint names no issuer host"))
	}
	cfg := resolvedConfig(opts...)
	return newEntitlementClient(endpoint, offerDerivedClient(cfg, cfg.peerRoundTripper()), rpcOptions(cfg)), nil
}

// newEntitlementClient builds an EntitlementClient for endpoint over httpClient, the
// signed client of the offer-derived leg, with the Connect options rpc.
func newEntitlementClient(
	endpoint helpers.EntitlementEndpoint, httpClient *http.Client, rpc []connectrpc.ClientOption,
) *EntitlementClient {
	return &EntitlementClient{
		rpc:      forav1connect.NewEntitlementServiceClient(httpClient, endpoint.URL(), rpc...),
		endpoint: endpoint,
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
		sent.Issuer = c.endpoint.Host().String()
		return nil
	}
	res, err := sendConfigured(ctx, configuredCall[forav1.IssueEntitlementsRequest, forav1.IssueEntitlementsResponse]{
		verb: newVerb(op, prepare),
		send: c.rpc.IssueEntitlements,
	}, &forav1.IssueEntitlementsRequest{})
	if err != nil {
		return nil, err
	}
	if e := res.GetEnrollment(); e != nil && !helpers.OnOrigin(c.endpoint, e.GetEnrollUri()) {
		// The issuer has answered, so this is not a refusal before sending (refused): it
		// is this client refusing the answer, as strict decoding refuses one.
		return nil, malformed(op, &helpers.RefusalError{
			Reason: reasonEnrollOffOrigin, Err: fmt.Errorf("enroll_uri is not on the origin of %s", c.endpoint.URL()),
		})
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
		sent.Issuer = c.endpoint.Host().String()
		return nil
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
