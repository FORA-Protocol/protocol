package resolvers

// The default client the resolver faces build when the caller injects none: the
// guarded client of every face that fetches a host another party named, the WBA
// directory reads included. It takes the face's RootCAs pool and builds its
// transport through internal/trust, so no proxy is honoured, a given pool is the
// only set of roots, and a pool that holds no certificate refuses every request.

import (
	"crypto/x509"
	"net/http"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
)

// guardedClient is NewGuardedClient with pool as the only roots a peer's certificate
// chain is verified against; a nil pool keeps the system pool. It is the client
// NewGuardedClient and NewGuardedClientWithRootCAs return, and the default client of
// the document readers (ReadOptions), the endpoint resolver and the
// registration-requirements reader (WellKnownOptions), the WBA key resolver
// (WBAKeyResolverOptions) and the WBA directory fetcher (WBADirectoryFetcherOptions),
// each of which passes its RootCAs field.
func guardedClient(pool *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout:       defaultWBAHTTPTimeout,
		Transport:     trust.Leg(nil, pool, NewGuardedTransport),
		CheckRedirect: schemeCheckRedirect,
	}
}
