package resolvers

// The default clients the resolver faces build when the caller injects none: the
// guarded client of the faces that fetch a host another party named, and the WBA
// directory client, which keeps the address guard even under SKIP_SSRF. Each takes
// the face's RootCAs pool and builds its transport through internal/trust, so no
// proxy is honoured, a given pool is the only set of roots, and a pool that holds no
// certificate refuses every request.

import (
	"crypto/x509"
	"net/http"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
)

// guardedClient is NewGuardedClientFromEnv with pool as the only roots a peer's
// certificate chain is verified against; a nil pool keeps the system pool. It is the
// default client of the document readers (ReadOptions), the endpoint resolver and the
// registration-requirements reader (WellKnownOptions), each of which passes its
// RootCAs field.
func guardedClient(pool *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout:       defaultWBAHTTPTimeout,
		Transport:     NewGuardedTransportWithRootCAs(nil, pool),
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
		Transport: trust.Leg(nil, pool, func(t *http.Transport) http.RoundTripper {
			return &schemeGuardRoundTripper{base: SSRFGuard(t)}
		}),
		// schemeCheckRedirect over SSRFCheckRedirect: identical depth cap, and the
		// stricter of the two scheme predicates, so a redirect cannot reach a
		// plaintext hop the initial request would have been refused.
		CheckRedirect: schemeCheckRedirect,
	}
}
