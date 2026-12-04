package resolvers

// Internal test: the SSRF guard on the built-in WBA HTTP client lives on an
// unexported constructor, so it is exercised from inside the package.

import (
	"crypto/x509"
	"net/http"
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

// guardedWBAStatus GETs target through the WBA resolver's default client, whose only
// roots are pool, and returns the final status, closing the body.
func guardedWBAStatus(t *testing.T, pool *x509.CertPool, target string) (int, error) {
	t.Helper()
	return harness.Status(t, newGuardedWBAClient(pool), target)
}

// TestGuardedWBAClientBlocksLoopback: the default (caller-injected-none) client
// must refuse to dial a loopback/private target. The WBA directory host is a
// caller-supplied Signature-Agent fetched BEFORE the ed25519 check, so an
// unguarded default is a pre-auth SSRF lever. The blocked address is a loopback
// server that counts the connections it is sent, so a successful GET here, or a
// connection, would prove the guard is absent.
func TestGuardedWBAClientBlocksLoopback(t *testing.T) {
	blocked := harness.NewBlocked(t)

	_, err := guardedWBAStatus(t, blocked.Trust, blocked.URL)
	harness.RequireGuardRefusal(t, err, blocked)
}

// TestNewWBAKeyResolverDefaultsToGuardedClient: constructing without opts.HTTP
// installs the guarded client, so the SSRF default is on unless the caller opts out by
// injecting their own client: a directory at a blocked address is refused by the guard
// and never dialled.
func TestNewWBAKeyResolverDefaultsToGuardedClient(t *testing.T) {
	blocked := harness.NewBlocked(t)
	r := NewWBAKeyResolver(WBAKeyResolverOptions{RootCAs: blocked.Trust})

	_, err := r.Resolve(helpers.WithSignatureAgent(t.Context(), blocked.URL), "thumbprint")
	harness.RequireGuardRefusal(t, err, nil)
}

// TestNewWellKnownEndpointResolverDefaultsToGuardedClient: the endpoint resolver's
// host is request-derived (a per-request Offer.exchange), so constructing without
// opts.HTTP must install the SSRF-guarded client — a guarded client refuses a
// loopback target, so a GET through the default must fail with an SSRF error (never
// reach the blocked origin).
func TestNewWellKnownEndpointResolverDefaultsToGuardedClient(t *testing.T) {
	blocked := harness.NewBlocked(t)
	// The scheme is https, so the scheme guard is not the refuser; the ADDRESS guard
	// must refuse the loopback host on its own.
	r := NewWellKnownEndpointResolver(WellKnownOptions{RootCAs: blocked.Trust})

	_, err := r.ResolveEndpoint(t.Context(), blocked.Host)
	harness.RequireGuardRefusal(t, err, nil)
}

// TestSSRFGuardNilsProxy: a base transport carrying a Proxy would tunnel the dial
// to the PROXY, so the dial-time address check would vet the proxy's IP instead of
// the true target — a full bypass. SSRFGuard must force Proxy=nil, so a guarded
// client built over a proxied base still refuses a loopback (internal) target at
// the dial seam rather than tunneling to the proxy.
func TestSSRFGuardNilsProxy(t *testing.T) {
	// A proxy that must never be used.
	guarded := SSRFGuard(harness.GuardedBase(t, harness.BaseProxy("http://127.0.0.1:9")))
	if guarded.Proxy != nil {
		t.Fatal("SSRFGuard did not nil the base transport's Proxy — a proxied CONNECT could tunnel past the dial guard")
	}
	blocked := harness.NewBlocked(t)
	_, err := harness.StatusOver(t, guarded, blocked.URL)
	harness.RequireGuardRefusal(t, err, blocked)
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
}

// TestGuardedClientRedirectDepthCap: the guarded client follows at most
// maxWBARedirects redirect hops and refuses the next — the real-dial confirmation
// that the client honors the shared redirect corpus (a chain exactly at the cap is
// followed to its 200 terminal; one hop over is refused with an SSRF error). This
// pins the cap so no future change silently inherits net/http's larger default.
func TestGuardedClientRedirectDepthCap(t *testing.T) {
	srv, chain := RedirectChainForTest(t, harness.Bytes(nil))

	// Exactly at the cap: all maxWBARedirects hops followed to the 200 terminal.
	status, err := guardedWBAStatus(t, srv.Trust, chain(maxWBARedirects))
	if err != nil {
		t.Fatalf("a chain of %d redirects (at the cap) was refused, want followed: %v", maxWBARedirects, err)
	}
	if status != http.StatusOK {
		t.Fatalf("at-cap chain StatusCode = %d, want 200", status)
	}

	// One hop over the cap: refused.
	_, err = guardedWBAStatus(t, srv.Trust, chain(maxWBARedirects+1))
	harness.RequireGuardRefusal(t, err, nil)
}

// TestGuardedWBAClientSurfacesNon2xx: a non-2xx directory response must surface
// as an ordinary (StatusCode, nil-error) response, never a transport error — the
// read classifies the status itself (a 404 is ErrDocumentNotFound and a 5xx is
// not, both wrapped with ErrDirectoryUnavailable, and neither is an unknown key).
// Parity with the Python (fetch_soft→None / fetch_strict→outage) and TS
// (fetchStrict→DirectoryUnavailable) non-2xx behavioral tests; Go's path is stock
// net/http, so this locks the contract rather than guarding custom wiring (the
// non-2xx crash that motivated this suite was Python's hand-built opener).
func TestGuardedClientSurfacesNon2xx(t *testing.T) {
	srv := harness.NewPeer(t)
	srv.Answer(harness.Bytes(nil).WithStatus(http.StatusNotFound))

	status, err := guardedWBAStatus(t, srv.Trust, srv.URL)
	if err != nil {
		t.Fatalf("non-2xx surfaced as a transport error, want a 404 response: %v", err)
	}
	if status != http.StatusNotFound {
		t.Fatalf("StatusCode = %d, want 404", status)
	}
}

// TestGuardedWBAClientRefusesRedirectScheme: a 302 into a non-http(s) scheme
// (ftp/…) must be refused by CheckRedirect BEFORE any dial to it — the guard is a
// deny-by-default scheme allowlist, not an ftp-specific block (telnet, gopher,
// file, data all follow the same rule). Parity with the Python
// test_guarded_fetch_refuses_redirect_to_ftp behavioral test. Exercises the real
// newGuardedWBAClient CheckRedirect; the ftp target is never contacted.
func TestGuardedClientRefusesRedirectScheme(t *testing.T) {
	srv := harness.NewPeer(t)
	srv.Answer(harness.Redirect("ftp://ftp.internal.example/secret"))

	// The initial hop is https on the peer, which the client reaches, so the refusal
	// is the redirect's: ftp is denied on EVERY hop regardless, which proves redirect
	// scheme re-vetting.
	_, err := guardedWBAStatus(t, srv.Trust, srv.URL)
	harness.RequireGuardRefusal(t, err, nil)
	if n := len(srv.Requests()); n != 1 {
		t.Fatalf("the peer received %d requests, want only the first hop", n)
	}
}

// TestGuardedWBAClientRefusesPlaintextByDefault pins the scheme half of the
// default client's posture, which arrived late: this client predates the scheme
// guard, and the change that introduced the guard shared the address classifier
// with this resolver while leaving the scheme policy behind. The directory fetch
// is the most exposed fetch in the SDK — the host comes from an unauthenticated
// header and the GET runs before the signature check — so it was the one place
// the documented "https unless opted out" posture did not hold.
//
// The origin is a peer, whose address the guard passes, so the refusal under test is
// the scheme one, not an address being blocked.
func TestGuardedWBAClientRefusesPlaintextByDefault(t *testing.T) {
	peer := harness.NewPeer(t)

	if _, err := guardedWBAStatus(t, peer.Trust, "http://"+peer.Host); err == nil {
		t.Fatal("plaintext http directory fetched in the default posture; want a refusal")
	}
	if n := peer.Connections(); n != 0 {
		t.Fatalf("the plaintext fetch opened %d connections to the peer, want none", n)
	}
	// The control: the same address over https is reached, so the refusal above is
	// the scheme's.
	if _, err := guardedWBAStatus(t, peer.Trust, peer.URL); err != nil {
		t.Fatalf("the https fetch of the same peer: %v", err)
	}
	if len(peer.Requests()) != 1 {
		t.Fatal("the control fetch did not reach the peer")
	}
}
