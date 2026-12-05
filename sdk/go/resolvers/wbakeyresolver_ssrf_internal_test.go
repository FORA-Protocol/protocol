package resolvers

// Internal test: the address classifier, ssrfBlocked, is unexported, so its range table
// is pinned from inside the package. The default-client cases beside it drive the public
// faces.

import (
	"net/netip"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// TestSSRFBlocked_ReservedRanges pins the reserved/non-public classification,
// including the ranges the old IsPrivate() heuristic missed: CGNAT,
// 0.0.0.0/8, and the v4-mapped / NAT64 forms that embed a private v4.
func TestSSRFBlocked_ReservedRanges(t *testing.T) {
	blocked := []string{
		"0.1.2.3",            // 0.0.0.0/8 non-zero host
		"10.0.0.1",           // RFC 1918
		"100.64.0.1",         // CGNAT — missed by IsPrivate()
		"127.0.0.1",          // loopback
		"169.254.169.254",    // link-local / cloud metadata
		"172.16.5.5",         // RFC 1918
		"192.168.1.1",        // RFC 1918
		"198.18.0.1",         // benchmarking
		"192.0.2.7",          // TEST-NET-1
		"::1",                // v6 loopback
		"fc00::1",            // ULA
		"fe80::1",            // v6 link-local
		"::ffff:169.254.1.1", // v4-mapped link-local — must unwrap
		"::ffff:10.0.0.1",    // v4-mapped RFC 1918
		"64:ff9b::a9fe:a9fe", // NAT64-embedded 169.254.169.254 — must unwrap
		"64:ff9b::0a00:0001", // NAT64-embedded 10.0.0.1
		"2001:db8::1",        // documentation
	}
	for _, s := range blocked {
		if !ssrfBlocked(netip.MustParseAddr(s)) {
			t.Errorf("ssrfBlocked(%s) = false, want blocked", s)
		}
	}
	allowed := []string{
		"8.8.8.8",              // public v4
		"1.1.1.1",              // public v4
		"93.184.216.34",        // public v4 (example.com)
		"2606:4700:4700::1111", // public v6 (cloudflare)
	}
	for _, s := range allowed {
		if ssrfBlocked(netip.MustParseAddr(s)) {
			t.Errorf("ssrfBlocked(%s) = true, want allowed", s)
		}
	}
}

// TestNewWBAKeyResolverDefaultsToGuardedClient: constructing without opts.HTTP installs
// the SSRF-guarded client, and Resolve fetches through it. The WBA directory host is a
// caller-supplied Signature-Agent fetched BEFORE the ed25519 check, so an unguarded
// default is a pre-auth SSRF lever. The blocked server is a TLS server on loopback that
// counts the connections it is sent, and its certificate is trusted through RootCAs, so
// Resolve must fail with the guard's address refusal and no connection. A default without
// the guard would dial the server and fail on a missing key, with no such token.
func TestNewWBAKeyResolverDefaultsToGuardedClient(t *testing.T) {
	blocked := harness.NewBlocked(t)
	r := NewWBAKeyResolver(WBAKeyResolverOptions{RootCAs: blocked.Trust})

	_, err := r.Resolve(helpers.WithSignatureAgent(t.Context(), blocked.URL), "thumbprint")
	harness.RequireGuardRefusal(t, err, blocked)
	if reason := helpers.RefusalReason(err); reason != reasonAddressRefused {
		t.Fatalf("Resolve of %s failed with %q (%v), want the address check's %s",
			blocked.Host, reason, err, reasonAddressRefused)
	}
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
	r := NewWellKnownEndpointResolver(WellKnownOptions{RootCAs: blocked.Trust})

	_, err := r.ResolveEndpoint(t.Context(), blocked.Host)
	harness.RequireGuardRefusal(t, err, blocked)
	if reason := helpers.RefusalReason(err); reason != reasonAddressRefused {
		t.Fatalf("endpoint resolver refused with %q (%v), want the address check's %s",
			reason, err, reasonAddressRefused)
	}
}

// TestSSRFGuardNilsCustomTLSDialers: net/http prefers a transport's own TLS
// dialer over DialContext for https, so a base carrying DialTLSContext (or the
// legacy DialTLS) would take the dial through the caller's dialer and the
// address pin would never run — on https, which is every FORA leg. SSRFGuard
// must clear both, so a guarded client built over such a base still refuses a
// loopback target at the dial seam.
//
// The base also carries the server's own TLS config, which is what a caller
// customising TLS legitimately supplies: that must keep working, and only the
// dialer is dropped.
func TestSSRFGuardNilsCustomTLSDialers(t *testing.T) {
	blocked := harness.NewBlocked(t)
	guarded := SSRFGuard(harness.DialingBase(blocked.Trust))
	if guarded.DialTLSContext != nil || guarded.DialTLS != nil {
		t.Fatal(
			"SSRFGuard left a custom TLS dialer installed — net/http prefers it over DialContext on https, so the address " +
				"pin never runs",
		)
	}
	if guarded.TLSClientConfig == nil {
		t.Error("SSRFGuard dropped the caller's TLS config; only the dialer is mutually exclusive with the pin")
	}
	_, err := harness.StatusOver(t, guarded, blocked.URL)
	harness.RequireGuardRefusal(t, err, blocked)
	if reason := helpers.RefusalReason(err); reason != reasonAddressRefused {
		t.Fatalf("dial refused with %q (%v), want the address check's %s", reason, err, reasonAddressRefused)
	}
}
