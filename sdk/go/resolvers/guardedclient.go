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
// and uses one it is given as given (AGENTS.md, "SDK code"). On the content fetch and
// the connect client's offer-derived legs the https check stays above it
// (internal/peerleg).

import (
	"crypto/x509"
	"fmt"
	"net/http"
	"strings"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peerleg"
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

// The reason tokens of the refusals the address check, the request build, the redirect
// policy and the deprecated port option report (sdk/parity/reasons.json);
// helpers.RefusalReason reads them from an error chain. The scheme check's token,
// scheme_refused, is peerleg.ReasonSchemeRefused, with the check and its refusal.
const (
	reasonAddressRefused  = "address_refused"
	reasonPortRefused     = "port_refused"
	reasonMalformedURL    = "malformed_url"
	reasonRedirectRefused = "redirect_refused"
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

// refuseSchemeOption is the refusal for a deprecated scheme option that names a
// scheme other than https, token scheme_refused (peerleg.ReasonSchemeRefused, the
// scheme check's own), so a value that once reached a plaintext peer is refused before
// anything is dialed, whatever client was injected. Its message names the option,
// since no dial and no guard is involved. An empty
// option means https and is not refused. Each face wraps it in the sentinel its
// callers classify (ErrDirectoryUnavailable, ErrNoEndpoint, ErrExchangeNotPermitted).
func refuseSchemeOption(scheme string) error {
	if scheme == "" || peerleg.Allows(scheme) {
		return nil
	}
	return &helpers.RefusalError{
		Reason: peerleg.ReasonSchemeRefused,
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
	return peerleg.RequireHTTPS(SSRFGuard(trust.Transport(base, nil)))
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

// redirectRefusal is the one refusal of a redirect the redirect policy does not follow,
// token redirect_refused: the hop past the cap, or one whose target carries credentials,
// which net/http would send as the request's Basic credentials. why names which. Nothing is
// dialed. Like the scheme refusal, its message does not name the SSRF guard: the policy is
// a redirect rule, not an address check.
func redirectRefusal(why string) error {
	return &helpers.RefusalError{Reason: reasonRedirectRefused, Err: fmt.Errorf("resolvers: refusing %s", why)}
}

// checkRedirectHop is the redirect policy the guarded client and SSRFCheckRedirect share,
// with allows the scheme decision each applies: the depth cap (redirectChainRefused), a
// target carrying credentials, then the target's scheme, refused when allows refuses it or
// when the hop steps down from https to plaintext http (an on-path party could then answer
// for the origin). The target's ADDRESS is re-pinned by the guarded dialer when the hop is
// dialed.
func checkRedirectHop(req *http.Request, via []*http.Request, allows func(string) bool) error {
	if redirectChainRefused(len(via)) {
		return redirectRefusal(fmt.Sprintf("more than %d redirects", maxWBARedirects))
	}
	if req.URL.User != nil {
		return redirectRefusal("a redirect carrying credentials")
	}
	if !allows(req.URL.Scheme) || stepsDown(req, via) {
		return fmt.Errorf("resolvers: refusing redirect: %w", peerleg.SchemeRefusal(req.URL.Scheme))
	}
	return nil
}

// stepsDown reports whether the hop to req leaves https for plaintext http.
func stepsDown(req *http.Request, via []*http.Request) bool {
	return len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "https") &&
		strings.EqualFold(req.URL.Scheme, "http")
}

// schemeCheckRedirect is the guarded client's CheckRedirect: checkRedirectHop under the
// https-only scheme check.
func schemeCheckRedirect(req *http.Request, via []*http.Request) error {
	return checkRedirectHop(req, via, peerleg.Allows)
}
