package resolvers

import (
	"context"
	"fmt"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// IssuerDiscovery is where an agent subscribes to and renews the entitlements of one
// site: the site's publisher, the fora.json it serves, which the agent's checks on a
// received entitlement read (helpers.CheckReceivedEntitlement), and the
// entitlement_endpoint the site names.
type IssuerDiscovery struct {
	Publisher helpers.Host
	Manifest  *forav1.WellKnownManifest
	Endpoint  helpers.EntitlementEndpoint
}

// DiscoverIssuer finds where to subscribe for the content at contentURL: it takes the
// publisher's host from the URL, reads that site's /.well-known/fora.json with no
// redirect, gates its version before any other member is read, and returns the
// entitlement_endpoint only when its host is the publisher or a listed contributor
// (helpers.IssuerEndpoint). The fora.json is read leniently, as every resolver reads a
// document it routes by: a member this SDK does not know is ignored, and a member
// served with the wrong type is absent from Manifest rather than a failure, so a
// member discovery does not read cannot fail it. An agent calls it again before each
// renewal, so a repointed endpoint or a removed contributor takes effect.
//
// A contentURL that helpers.ParseHTTPSURL refuses wraps helpers.ErrInvalidHost. A fora.json that
// cannot be read, or is not a JSON object, wraps ErrDirectoryUnavailable (with
// ErrRedirectRefused for any 3xx),
// one of an unsupported version ErrManifestVersionRefused, and a site that names no
// usable endpoint helpers.ErrNoEntitlementEndpoint.
func DiscoverIssuer(ctx context.Context, contentURL string, opts ReadOptions) (*IssuerDiscovery, error) {
	_, publisher, err := helpers.ParseHTTPSURL(contentURL)
	if err != nil {
		return nil, fmt.Errorf("resolvers: discover issuer: %w", err)
	}
	members, err := readManifestMembers(ctx, opts.client(), publisher.String())
	if err != nil {
		return nil, fmt.Errorf("resolvers: discover issuer: %w", err)
	}
	m := decodeMembers(members, &forav1.WellKnownManifest{})
	endpoint, err := helpers.IssuerEndpoint(publisher, m)
	if err != nil {
		return nil, fmt.Errorf("resolvers: discover issuer: %w", err)
	}
	return &IssuerDiscovery{Publisher: publisher, Manifest: m, Endpoint: endpoint}, nil
}
