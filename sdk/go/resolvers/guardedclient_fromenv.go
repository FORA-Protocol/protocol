package resolvers

// The SSRF-guarded HTTP client factories.
//
// Every fetch whose target another party can influence (WBA directory, content,
// usage-report POST, well-known probe) goes through a client built here. The guard has
// two parts, and nothing turns either off: the dial-time address guard (SSRFGuard)
// refuses to dial a reserved or non-public address, and the scheme guard accepts https
// only. A caller that must reach a private or plaintext origin supplies its own client
// through the option that takes one, and owns that client's policy from then on.

import (
	"crypto/x509"
	"fmt"
	"net/http"
	"strings"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
)

// NewGuardedClientFromEnv builds the guarded HTTP client: the dial-time address pin and
// the https-only scheme guard, both always on. It dials through a transport whose Proxy
// is nil, so a set HTTP(S)_PROXY is never honoured: it cannot tunnel a private target
// past the dial-time address pin.
//
// Deprecated: the client no longer reads the environment, and the SKIP_SSRF and
// ALLOW_INSECURE variables it once read have no effect. Use NewGuardedClientWithRootCAs
// with a nil pool, which builds the same client.
func NewGuardedClientFromEnv() *http.Client { return guardedClient(nil) }

// NewGuardedClientWithRootCAs is the guarded client with pool as the only roots a
// peer's certificate chain is verified against: the same guards, the same timeout and
// redirect policy, and no proxy from the environment. A nil pool keeps the system pool.
func NewGuardedClientWithRootCAs(pool *x509.CertPool) *http.Client { return guardedClient(pool) }

// NewGuardedTransport returns the guarded round-tripper — the https-only scheme guard
// over the dial-time address pin — with base underneath it. Both guards are always
// on. Both paths start from the same transport: a clone of base with its Proxy
// dropped, or, for a nil base, the SDK's own fresh transport with the system pool,
// built from settings the SDK writes out and never from http.DefaultTransport. So no
// proxy is honoured on either path, whether it comes from the environment or from
// base.
//
// base exists so a caller can carry its OWN transport settings (a tuned
// connection pool, client certificates) UNDER the guard rather than instead of
// it. That distinction is the whole point: every consumer of this transport dials
// a host some other party named, so the guard is not a default a caller may
// replace. Handing over a base is the supported way to customise the dial; a caller
// that must reach a private or plaintext origin supplies its own client instead.
//
// The caller's value is never mutated. SSRFGuard also drops the custom TLS dialer,
// which net/http prefers over the pinned dialer on https; a proxy would likewise
// tunnel a private target past the pin. TLSClientConfig is kept, so client
// certificates and a pinned root set are carried the way the pin allows.
func NewGuardedTransport(base *http.Transport) http.RoundTripper {
	return &schemeGuardRoundTripper{base: SSRFGuard(trust.Transport(base, nil))}
}

// NewGuardedTransportWithRootCAs is NewGuardedTransport with pool as the only roots a
// peer's certificate chain is verified against. The pool replaces the root set of
// base's TLSClientConfig, whose other settings are kept, and base itself is never
// mutated. A nil pool is no trust parameter: the result is NewGuardedTransport(base).
// A pool that holds no certificate names no root, so no transport is built: every
// request on the returned round-tripper fails, before any dial, with an error that
// names the empty pool.
func NewGuardedTransportWithRootCAs(base *http.Transport, pool *x509.CertPool) http.RoundTripper {
	return trust.Leg(base, pool, NewGuardedTransport)
}

// schemeGuardRoundTripper enforces the scheme policy on the INITIAL request
// before any dial: https is allowed, every other scheme denied. A denied scheme is
// refused up front with an "SSRF guard" error, so an http target never reaches the
// transport.
type schemeGuardRoundTripper struct {
	base http.RoundTripper
}

func (g *schemeGuardRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if !schemeGuardAllows(req.URL.Scheme) {
		return nil, fmt.Errorf(
			"resolvers: refusing to dial disallowed scheme %q (SSRF guard)", req.URL.Scheme)
	}
	return g.base.RoundTrip(req)
}

// schemeGuardAllows is the scheme decision: https only, everything else denied (a
// scheme denylist is unwinnable — http, ftp, ftps, telnet, gopher, file, data,
// dict, …). Case-insensitive per RFC 3986.
func schemeGuardAllows(scheme string) bool {
	return strings.EqualFold(scheme, "https")
}

// schemeCheckRedirect bounds redirect depth and re-vets every redirect target's
// scheme under the same https-only policy; the redirect target's ADDRESS is
// re-pinned automatically by the guarded dialer.
func schemeCheckRedirect(req *http.Request, via []*http.Request) error {
	if redirectChainRefused(len(via)) {
		return fmt.Errorf("resolvers: too many redirects (SSRF guard)")
	}
	if !schemeGuardAllows(req.URL.Scheme) {
		return fmt.Errorf(
			"resolvers: refusing redirect to disallowed scheme %q (SSRF guard)", req.URL.Scheme)
	}
	return nil
}
