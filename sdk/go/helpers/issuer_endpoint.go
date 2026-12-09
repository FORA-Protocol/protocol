package helpers

import (
	"errors"
	"fmt"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// ErrNoEntitlementEndpoint reports a publisher's fora.json that names no
// entitlement_endpoint an agent may use: none at all, or one that is not https on the
// origin of the publisher or of a listed contributor. A refusal for it carries the
// reason no_entitlement_endpoint.
var ErrNoEntitlementEndpoint = errors.New("helpers: the site names no usable entitlement endpoint")

// EntitlementEndpoint is an entitlement_endpoint as an agent calls it: an https URL
// with no userinfo, query or fragment, and the Host it names, parsed once. The only way
// to make one is IssuerEndpoint, from the fora.json of the site it serves; for an
// endpoint on the publisher's own host, that fora.json need name nothing else. The
// zero value names no endpoint.
type EntitlementEndpoint struct {
	url  string
	host Host
}

// parseEntitlementEndpoint reads raw as an entitlement endpoint: an https URL that
// ParseHTTPSURL accepts, with no query. It refuses anything else with
// ErrNoEntitlementEndpoint and the reason no_entitlement_endpoint. The refusal names
// the value as ParseHTTPSURL does, with its userinfo redacted, and an endpoint with a
// query without it (RedactURL).
func parseEntitlementEndpoint(raw string) (EntitlementEndpoint, error) {
	u, h, err := ParseHTTPSURL(raw)
	if err != nil {
		return EntitlementEndpoint{}, refuseNoEndpoint(fmt.Errorf("%w: %w", ErrNoEntitlementEndpoint, err))
	}
	if u.RawQuery != "" || u.ForceQuery {
		return EntitlementEndpoint{}, refuseNoEndpoint(fmt.Errorf("%w: %q carries a query",
			ErrNoEntitlementEndpoint, RedactURL(raw)))
	}
	return EntitlementEndpoint{url: raw, host: h}, nil
}

// URL returns the endpoint as written.
func (e EntitlementEndpoint) URL() string { return e.url }

// Host returns the host the endpoint names: the issuer a call to it addresses.
func (e EntitlementEndpoint) Host() Host { return e.host }

// IsZero reports whether e is the zero EntitlementEndpoint, which names no endpoint.
func (e EntitlementEndpoint) IsZero() bool { return e.host.IsZero() }

// IssuerEndpoint returns the entitlement_endpoint of the site whose fora.json is
// manifest, served by the host publisher: the one URL where agents subscribe and
// renew. It returns the endpoint only when the site names one that is an https URL
// (ParseHTTPSURL) with no query, and its host is publisher itself or a host the
// manifest lists in catalog_contributors, under the one host comparison rule. Any
// other endpoint is ignored, as the protocol requires, and IssuerEndpoint refuses with
// ErrNoEntitlementEndpoint and the reason no_entitlement_endpoint. The endpoint names
// where to subscribe, never who may issue: that is MayIssueFor.
func IssuerEndpoint(publisher Host, manifest *forav1.WellKnownManifest) (EntitlementEndpoint, error) {
	raw := manifest.GetEntitlementEndpoint()
	if raw == "" {
		return EntitlementEndpoint{}, refuseNoEndpoint(fmt.Errorf("%w: %s names none", ErrNoEntitlementEndpoint, publisher))
	}
	e, err := parseEntitlementEndpoint(raw)
	if err != nil {
		return EntitlementEndpoint{}, err
	}
	if !MayIssueFor(e.host, publisher, manifest) {
		return EntitlementEndpoint{}, refuseNoEndpoint(fmt.Errorf(
			"%w: %q is on neither the publisher nor a listed contributor", ErrNoEntitlementEndpoint, raw))
	}
	return e, nil
}

func refuseNoEndpoint(err error) error {
	return refusedFor(ReasonNoEntitlementEndpoint, err)
}

// OnOrigin reports whether uri is an https URL (ParseHTTPSURL) on the origin of
// endpoint: the same host and port under the one host comparison rule. An agent
// refuses an enroll_uri, and drops a manage_uri, that is not on the origin of the
// entitlement_endpoint it called, so it shows its human nothing from another origin.
func OnOrigin(endpoint EntitlementEndpoint, uri string) bool {
	_, h, err := ParseHTTPSURL(uri)
	return err == nil && !endpoint.IsZero() && h == endpoint.host
}
