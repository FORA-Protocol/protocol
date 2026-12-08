package resolvers_test

// The default clients and SSRFGuard, driven at a blocked address through the public faces.

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// TestNewWBAKeyResolverDefaultsToGuardedClient: constructing without opts.HTTP installs
// the SSRF-guarded client, and Resolve fetches through it. The WBA directory host is a
// caller-supplied Signature-Agent fetched BEFORE the ed25519 check, so an unguarded
// default is a pre-auth SSRF lever. The blocked server is a TLS server on loopback that
// counts the connections it is sent, and its certificate is trusted through RootCAs, so
// Resolve must fail with the guard's address refusal and no connection. A default without
// the guard would dial the server and fail on a missing key, with no such token.
func TestNewWBAKeyResolverDefaultsToGuardedClient(t *testing.T) {
	blocked := harness.NewBlocked(t)
	r := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{RootCAs: blocked.Trust})

	_, err := r.Resolve(helpers.WithSignatureAgent(t.Context(), blocked.URL), "thumbprint")
	stack.RequireGuardRefusal(t, err, blocked, "address_refused")
}

// TestNewWellKnownEndpointResolverDefaultsToGuardedClient: the endpoint resolver's
// host is request-derived (a per-request Offer.exchange), so constructing without
// opts.HTTP must install the SSRF-guarded client — a guarded client refuses a
// loopback target, so a GET through the default must fail with the guard's address
// refusal, never reaching the blocked origin.
func TestNewWellKnownEndpointResolverDefaultsToGuardedClient(t *testing.T) {
	blocked := harness.NewBlocked(t)
	// The scheme is https, so the scheme guard is not the refuser; the ADDRESS guard
	// must refuse the loopback host on its own.
	r := resolvers.NewWellKnownEndpointResolver(resolvers.WellKnownOptions{RootCAs: blocked.Trust})

	_, err := r.ResolveEndpoint(t.Context(), blocked.Host)
	stack.RequireGuardRefusal(t, err, blocked, "address_refused")
}

// TestSSRFGuardNilsCustomTLSDialers: net/http prefers a transport's own TLS
// dialer over DialContext for https, so a base carrying DialTLSContext (or the
// legacy DialTLS) would take the dial through the caller's dialer and the
// address pin would never run — on https, which is every FORA leg. SSRFGuard
// must clear both, so a guarded client built over such a base still refuses a
// loopback target at the dial seam.
//
// The base carries both dialer fields. The legacy one is held by the refusal below:
// with only the current field cleared, net/http calls the legacy one and the dial
// leaves the guard.
//
// The base also carries the server's own TLS config, which is what a caller
// customising TLS legitimately supplies: that must keep working, and only the
// dialer is dropped.
func TestSSRFGuardNilsCustomTLSDialers(t *testing.T) {
	blocked := harness.NewBlocked(t)
	guarded := resolvers.SSRFGuard(harness.DialingBase(blocked.Trust))
	if guarded.DialTLSContext != nil {
		t.Fatal(
			"SSRFGuard left a custom TLS dialer installed — net/http prefers it over DialContext on https, so the address " +
				"pin never runs",
		)
	}
	if guarded.TLSClientConfig == nil {
		t.Error("SSRFGuard dropped the caller's TLS config; only the dialer is mutually exclusive with the pin")
	}
	_, err := harness.StatusOver(t, guarded, blocked.URL)
	stack.RequireGuardRefusal(t, err, blocked, "address_refused")
}
