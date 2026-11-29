package resolvers

// The ONE env-driven, best-effort SSRF-guarded HTTP client factory.
//
// NewGuardedClientFromEnv is the single public construction path every FORA
// consumer uses for ANY third-party-influenceable fetch (WBA directory, content,
// usage-report POST, well-known probe). Its behavior is driven by two orthogonal
// env flags — nothing else. There is no deployment-stack allow-list, no config
// error, and no deployment policy: an operator opts out of a guard by setting its flag.
//
//   - SKIP_SSRF toggles the dial-time ADDRESS guard. Default off: the client
//     refuses to dial reserved / non-public addresses (SSRFGuard). Set it to
//     reach a private/loopback target (tests, on-prem, compose stacks).
//   - ALLOW_INSECURE toggles the SCHEME guard. Default off: https only. Set it to
//     permit plaintext http.
//
// The two dimensions are independent, so the four flag combinations are:
//
//	SKIP_SSRF ALLOW_INSECURE  address guard  scheme
//	off       off             on            https-only   (production default)
//	off       on              on            http+https
//	on        off             off           https-only
//	on        on              off           http+https   (fully plain)

import (
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
)

const (
	// envSkipSSRF, when truthy, drops the dial-time address guard.
	envSkipSSRF = "SKIP_SSRF"
	// envAllowInsecure, when truthy, permits plaintext http (else https only).
	envAllowInsecure = "ALLOW_INSECURE"
)

// envFlag reads a boolean env flag: true iff the value is "true" (any case) or
// "1". Every other value (including unset and "0") is false.
func envFlag(name string) bool {
	v := os.Getenv(name)
	return strings.EqualFold(v, "true") || v == "1"
}

// skipSSRF reports whether the dial-time address guard is disabled.
func skipSSRF() bool { return envFlag(envSkipSSRF) }

// allowInsecure reports whether plaintext http is permitted.
func allowInsecure() bool { return envFlag(envAllowInsecure) }

// NewGuardedClientFromEnv builds the single env-driven best-effort guarded HTTP
// client. SKIP_SSRF toggles the dial-time address pin; ALLOW_INSECURE toggles the
// https-only scheme guard. Both default to the guarded posture. Both paths dial
// through a transport whose Proxy is nil, so a set HTTP(S)_PROXY is never honoured:
// on the guarded path it cannot tunnel a private target past the dial-time address
// pin.
func NewGuardedClientFromEnv() *http.Client { return guardedClient(nil) }

// guardedClient is NewGuardedClientFromEnv with pool as the only roots a peer's
// certificate chain is verified against; a nil pool keeps the system pool. It is the
// default client of the document readers (ReadOptions), the endpoint resolver and the
// registration-requirements reader (WellKnownOptions), each of which passes its
// RootCAs field.
func guardedClient(pool *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout:       defaultWBAHTTPTimeout,
		Transport:     NewGuardedTransport(trust.Transport(nil, pool)),
		CheckRedirect: schemeCheckRedirect,
	}
}

// newGuardedWBAClient is the HTTP client used when the caller injects none. The
// directory host is derived from a caller-supplied Signature-Agent and the fetch
// runs BEFORE the ed25519 signature check, so an unguarded default is a pre-auth
// SSRF lever against internal networks. A deployment that must reach a private
// directory (tests, on-prem) injects its own HTTP client and owns its transport
// policy from then on — including the scheme.
//
// It installs the dial-time address guard, the initial-request scheme guard
// (https, plus plaintext http only under ALLOW_INSECURE), and the redirect
// scheme+depth guard. Its transport takes no proxy from the environment, and pool,
// when non-nil, is the only set of roots a directory's certificate is verified
// against; nil keeps the system pool.
//
// The scheme guard arrived here late. This client was written three days before
// the guard existed, and the change that introduced it shared the address
// classifier with this resolver while leaving the scheme policy behind — so the
// posture design-history describes ("https unless opted out") held everywhere
// except the most exposed fetch in the SDK.
func newGuardedWBAClient(pool *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: defaultWBAHTTPTimeout,
		// Address guard FIRST and unconditionally. This is the one place it is not
		// negotiable: NewGuardedClientFromEnv lets SKIP_SSRF switch its address pin
		// off, and this fetch — host from an unauthenticated header, GET before the
		// signature check — is the last one that should carry that escape hatch. So
		// this client takes the scheme half of the env policy and keeps the
		// stricter address half.
		Transport: &schemeGuardRoundTripper{base: SSRFGuard(trust.Transport(nil, pool))},
		// schemeCheckRedirect over SSRFCheckRedirect: identical depth cap, and the
		// stricter of the two scheme predicates, so a redirect cannot reach a
		// plaintext hop the initial request would have been refused.
		CheckRedirect: schemeCheckRedirect,
	}
}

// NewGuardedTransport returns the guarded round-tripper — the scheme guard over
// the dial-time address pin — with base underneath it, honouring the same two env
// flags NewGuardedClientFromEnv reads. A nil base gets a fresh transport with no
// proxy.
//
// base exists so a caller can carry its OWN transport settings (a tuned
// connection pool, client certificates) UNDER the guard rather than instead of
// it. That distinction is the whole point: every consumer of this transport dials
// a host some other party named, so the guard is not a default a caller may
// replace. Handing over a base is the supported way to customise the dial; the
// only way to drop the guard is the deliberate, deployment-level SKIP_SSRF /
// ALLOW_INSECURE opt-out.
//
// SSRFGuard clones what it is given, so the caller's value is never mutated, and
// drops the two settings that would route a dial around the address pin: a proxy,
// which would tunnel a private target past it, and a custom TLS dialer, which
// net/http prefers over the pinned dialer on https. TLSClientConfig is kept, so
// client certificates and a pinned root set are carried the way the pin allows.
func NewGuardedTransport(base *http.Transport) http.RoundTripper {
	var inner http.RoundTripper
	switch {
	case !skipSSRF():
		inner = SSRFGuard(base) // dial-time address pin, no proxy
	case base != nil:
		inner = base.Clone()
	default:
		inner = trust.Transport(nil, nil) // no address guard, no proxy from the environment
	}
	return &schemeGuardRoundTripper{base: inner}
}

// schemeGuardRoundTripper enforces the scheme policy on the INITIAL request
// before any dial: https is always allowed, plaintext http only under
// ALLOW_INSECURE, every other scheme denied. A denied scheme is refused up front
// with an "SSRF guard" error, so an http target in the default posture never
// reaches the transport.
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

// schemeGuardAllows is the two-flag scheme decision: https always, http only
// under ALLOW_INSECURE, everything else denied (a scheme denylist is unwinnable —
// ftp, ftps, telnet, gopher, file, data, dict, …). Case-insensitive per RFC 3986.
func schemeGuardAllows(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "https":
		return true
	case "http":
		return allowInsecure()
	default:
		return false
	}
}

// schemeCheckRedirect bounds redirect depth and re-vets every redirect target's
// scheme under the SAME two-flag policy (https always, http only under
// ALLOW_INSECURE); the redirect target's ADDRESS is re-pinned automatically by
// the guarded dialer when the address guard is on.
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
