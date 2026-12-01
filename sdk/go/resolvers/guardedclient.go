package resolvers

// The SSRF-guarded transport, and the client over it.
//
// NewGuardedTransport is the one guard composition every leg the SDK builds for a
// third-party-influenceable fetch dials through: the content fetch and the connect
// client's offer-derived legs compose it over their base transport, and
// NewGuardedClient, the client the resolver faces default to (WBA directory,
// well-known probe, document reads), is a client over it. Its policy has no switch:
// it refuses to dial a reserved or non-public address (SSRFGuard), and it dials
// https only. Nothing it reads, the environment included, relaxes either check.
//
// Every leg also takes the caller's own client or transport through a public option,
// and uses one it is given as given: the guard and the trust parameter apply only to
// the clients the SDK builds, and a supplied client is the caller's responsibility,
// SSRF protection included (AGENTS.md, "SDK code"). On the content fetch and the
// connect client's offer-derived legs the https check stays above a supplied
// transport (RequireHTTPS), as a protocol rule rather than SSRF protection.

import (
	"crypto/x509"
	"fmt"
	"net/http"
	"strings"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
)

// NewGuardedClient builds the guarded HTTP client: the dial-time address pin, the
// https-only scheme check on the initial request and on every redirect, and the
// shared redirect-depth cap. It dials through a transport whose Proxy is nil, so a
// set HTTP(S)_PROXY is never honoured and cannot tunnel a private target past the
// address pin. A peer's certificate chain is verified against the system pool.
func NewGuardedClient() *http.Client { return guardedClient(nil) }

// NewGuardedClientWithRootCAs is NewGuardedClient with pool as the only roots a
// peer's certificate chain is verified against: the same guards, the same timeout
// and redirect policy, and no proxy from the environment. A nil pool keeps the
// system pool, which is NewGuardedClient. A pool that holds no certificate is
// refused, never read as the system pool: every request on the client fails with an
// error that names the empty pool, before any dial.
func NewGuardedClientWithRootCAs(pool *x509.CertPool) *http.Client { return guardedClient(pool) }

// NewGuardedClientFromEnv returns NewGuardedClient(). It reads nothing from the
// environment.
//
// Deprecated: use NewGuardedClient. NewGuardedClientFromEnv is removed in 2.0.
func NewGuardedClientFromEnv() *http.Client {
	return NewGuardedClient()
}

// The reason tokens of the refusals the guard's two checks, the request build and the
// deprecated options report (sdk/parity/reasons.json); helpers.RefusalReason reads them
// from an error chain.
const (
	reasonAddressRefused = "address_refused"
	reasonSchemeRefused  = "scheme_refused"
	reasonPortRefused    = "port_refused"
	reasonMalformedURL   = "malformed_url"
)

// malformedURL is the one refusal of a URL that does not form a request (its authority
// is not one the URL parser accepts), token malformed_url. err is the parser's error;
// nothing is dialed.
func malformedURL(err error) error {
	return &helpers.RefusalError{Reason: reasonMalformedURL, Err: err}
}

// addressRefusal is the one refusal of the dial-time address check, token
// address_refused. It is the same error for every reason the check refuses (a host that
// does not resolve, an empty answer, a reserved address), and it names only the host
// the caller supplied, so neither the token nor the message can serve as a DNS oracle
// against internal networks.
func addressRefusal(host string) error {
	return &helpers.RefusalError{
		Reason: reasonAddressRefused,
		Err:    fmt.Errorf("resolvers: refusing to dial %q (SSRF guard)", host),
	}
}

// schemeRefusal is the refusal of a scheme other than https by the scheme check, for a
// request and for a redirect target. It and refuseSchemeOption's refusal of a deprecated
// scheme option report the same token, scheme_refused.
func schemeRefusal(scheme string) error {
	return &helpers.RefusalError{
		Reason: reasonSchemeRefused,
		Err:    fmt.Errorf("resolvers: refusing to dial disallowed scheme %q (SSRF guard)", scheme),
	}
}

// refuseSchemeOption is the refusal for a deprecated scheme option that names a
// scheme other than https, token scheme_refused, so a value that once reached a
// plaintext peer is refused before anything is dialed, whatever client was injected.
// Its message names the option, since no dial and no guard is involved. An empty
// option means https and is not refused. Each face wraps it in the sentinel its
// callers classify (ErrDirectoryUnavailable, ErrNoEndpoint, ErrExchangeNotPermitted).
func refuseSchemeOption(scheme string) error {
	if scheme == "" || schemeGuardAllows(scheme) {
		return nil
	}
	return &helpers.RefusalError{
		Reason: reasonSchemeRefused,
		Err:    fmt.Errorf("the scheme option %q is refused; the SDK dials https only", scheme),
	}
}

// NewGuardedTransport returns the guarded round-tripper, the https-only scheme
// check over the dial-time address pin, with base underneath it. It starts from a
// clone of base with its Proxy dropped, or, for a nil base, the SDK's own fresh
// transport with the system pool, built from settings the SDK writes out and never
// from http.DefaultTransport. So no proxy is honoured, whether it comes from the
// environment or from base.
//
// base exists so a caller can carry its OWN transport settings (a tuned
// connection pool, client certificates) UNDER the guard rather than instead of
// it. Handing over a base is the way to customise the dial and keep the guard; a
// caller that wants its own policy supplies its own client or transport to the leg
// instead, and owns that policy.
//
// The caller's value is never mutated. SSRFGuard also drops the custom TLS dialer,
// which net/http prefers over the pinned dialer on https; a proxy would likewise
// tunnel a private target past the pin. TLSClientConfig is kept, so client
// certificates and a pinned root set are carried the way the pin allows.
func NewGuardedTransport(base *http.Transport) http.RoundTripper {
	return RequireHTTPS(SSRFGuard(trust.Transport(base, nil)))
}

// RequireHTTPS wraps base with the scheme check alone: a request whose scheme is
// not https is refused before base sees it, with the scheme_refused refusal
// NewGuardedTransport returns. The content fetch and the connect client's
// offer-derived legs put it ABOVE a transport the caller supplies, which is
// otherwise used as given. It is a protocol rule, not SSRF protection: those legs
// carry a signature or a proof of possession, and neither may travel over
// plaintext, whatever transport dials the request.
func RequireHTTPS(base http.RoundTripper) http.RoundTripper {
	return &schemeGuardRoundTripper{base: base}
}

// schemeGuardRoundTripper enforces the scheme policy on the INITIAL request
// before any dial: https is allowed, every other scheme denied, plaintext http
// included. A denied scheme is refused up front with an "SSRF guard" error, so an
// http target never reaches the transport.
type schemeGuardRoundTripper struct {
	base http.RoundTripper
}

func (g *schemeGuardRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if !schemeGuardAllows(req.URL.Scheme) {
		return nil, schemeRefusal(req.URL.Scheme)
	}
	return g.base.RoundTrip(req)
}

// schemeGuardAllows is the scheme decision: https, and nothing else (a scheme
// denylist is unwinnable: http, ftp, ftps, telnet, gopher, file, data, dict, ...).
// Case-insensitive per RFC 3986.
func schemeGuardAllows(scheme string) bool {
	return strings.EqualFold(scheme, "https")
}

// schemeCheckRedirect bounds redirect depth and re-vets every redirect target's
// scheme under the SAME https-only policy; the redirect target's ADDRESS is
// re-pinned automatically by the guarded dialer.
func schemeCheckRedirect(req *http.Request, via []*http.Request) error {
	if redirectChainRefused(len(via)) {
		return fmt.Errorf("resolvers: too many redirects (SSRF guard)")
	}
	if !schemeGuardAllows(req.URL.Scheme) {
		return fmt.Errorf("resolvers: refusing redirect: %w", schemeRefusal(req.URL.Scheme))
	}
	return nil
}
