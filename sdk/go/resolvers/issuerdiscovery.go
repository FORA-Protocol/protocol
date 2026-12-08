package resolvers

import (
	"context"
	"fmt"
	"net/url"

	"google.golang.org/protobuf/encoding/protojson"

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
	Endpoint  string
}

// DiscoverIssuer finds where to subscribe for the content at contentURL: it takes the
// publisher's host from the URL, reads that site's /.well-known/fora.json with no
// redirect, gates its version, and returns the entitlement_endpoint only when its host
// is the publisher or a listed contributor (helpers.IssuerEndpoint). The fora.json is
// read leniently, as every resolver reads a document it routes by: a member this SDK
// does not know is ignored. An agent calls it again before each renewal, so a
// repointed endpoint or a removed contributor takes effect.
//
// A contentURL that is not an https URL wraps helpers.ErrInvalidHost. A fora.json that
// cannot be read wraps ErrDirectoryUnavailable (with ErrRedirectRefused for any 3xx),
// one of an unsupported version ErrManifestVersionRefused, and a site that names no
// usable endpoint helpers.ErrNoEntitlementEndpoint.
func DiscoverIssuer(ctx context.Context, contentURL string, opts ReadOptions) (*IssuerDiscovery, error) {
	u, err := url.Parse(contentURL)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return nil, fmt.Errorf("resolvers: discover issuer: %w: %q is not an https URL", helpers.ErrInvalidHost, contentURL)
	}
	publisher, err := helpers.ParseHost(u.Host)
	if err != nil {
		return nil, fmt.Errorf("resolvers: discover issuer: %w", err)
	}
	f, err := fetchDocumentNoRedirect(ctx, opts.client(), "https://"+publisher.String()+helpers.WellKnownPath)
	if err != nil {
		return nil, fmt.Errorf("resolvers: discover issuer: %w", err)
	}
	var m forav1.WellKnownManifest
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(f.body, &m); err != nil {
		return nil, fmt.Errorf("resolvers: discover issuer: %w: decode: %w", ErrDirectoryUnavailable, err)
	}
	if err := helpers.CheckWellKnownManifestVersion(m.GetVer()); err != nil {
		return nil, fmt.Errorf("resolvers: discover issuer: %w", err)
	}
	endpoint, err := helpers.IssuerEndpoint(publisher, &m)
	if err != nil {
		return nil, err
	}
	return &IssuerDiscovery{Publisher: publisher, Manifest: &m, Endpoint: endpoint}, nil
}
