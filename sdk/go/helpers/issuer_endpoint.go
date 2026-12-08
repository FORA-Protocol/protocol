package helpers

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// ErrNoEntitlementEndpoint reports a publisher's fora.json that names no
// entitlement_endpoint an agent may use: none at all, or one that is not https on the
// origin of the publisher or of a listed contributor. A refusal for it carries the
// reason no_entitlement_endpoint.
var ErrNoEntitlementEndpoint = errors.New("helpers: the site names no usable entitlement endpoint")

// IssuerEndpoint returns the entitlement_endpoint of the site whose fora.json is
// manifest, served by the host publisher: the one URL where agents subscribe and
// renew. It returns the endpoint only when the site names one, it is an https URL
// with no userinfo, query or fragment, and its host is publisher itself or a host the
// manifest lists in catalog_contributors, under the one host comparison rule. Any
// other endpoint is ignored, as the protocol requires, and IssuerEndpoint refuses with
// ErrNoEntitlementEndpoint. The endpoint names where to subscribe, never who may
// issue: that is MayIssueFor.
func IssuerEndpoint(publisher Host, manifest *forav1.WellKnownManifest) (string, error) {
	raw := manifest.GetEntitlementEndpoint()
	if raw == "" {
		return "", refuseNoEndpoint(fmt.Errorf("%w: %s names none", ErrNoEntitlementEndpoint, publisher))
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		strings.Contains(raw, "#") {
		return "", refuseNoEndpoint(fmt.Errorf("%w: %q is not an https URL", ErrNoEntitlementEndpoint, raw))
	}
	host, err := ParseHost(u.Host)
	if err != nil || !MayIssueFor(host, publisher, manifest) {
		return "", refuseNoEndpoint(fmt.Errorf(
			"%w: %q is on neither the publisher nor a listed contributor", ErrNoEntitlementEndpoint, raw))
	}
	return raw, nil
}

func refuseNoEndpoint(err error) error {
	return &RefusalError{Reason: "no_entitlement_endpoint", Err: err}
}

// OnOrigin reports whether uri is an https URL on the origin of endpoint, an https
// URL: the same host and port under the one host comparison rule. An agent refuses
// an enroll_uri, and drops a manage_uri, that is not on the origin of the
// entitlement_endpoint it called, so it shows its human nothing from another origin.
func OnOrigin(endpoint, uri string) bool {
	origin, ok := httpsHost(endpoint)
	if !ok {
		return false
	}
	h, ok := httpsHost(uri)
	return ok && h == origin
}

// httpsHost is the Host of an https URL with no userinfo, and false for anything
// else.
func httpsHost(raw string) (Host, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return Host{}, false
	}
	h, err := ParseHost(u.Host)
	return h, err == nil
}
