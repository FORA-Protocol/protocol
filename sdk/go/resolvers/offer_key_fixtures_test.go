package resolvers_test

// The offer-key cache fixtures the resolver tests and the revocation-evaluation corpus
// share. They sit in a file that declares no test (ADR-003 rule 5).

import (
	"crypto/x509"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// offerKeyResolver is a cache over roots, with the given TTL and a clock that reads
// *now; a zero ttl keeps the SDK's default.
func offerKeyResolver(roots *x509.CertPool, ttl time.Duration, now *time.Time) *resolvers.CachedOfferKeyResolver {
	return resolvers.NewCachedOfferKeyResolver(resolvers.CachedOfferKeyResolverConfig{
		RootCAs: roots,
		TTL:     ttl,
		Now:     func() time.Time { return *now },
	})
}

// exchangeServing is an origin serving a directory of jwks, with the revocation list
// the directory names when revoked is not nil.
func exchangeServing(t *testing.T, revoked []string, jwks ...*forav1.JsonWebKey) *wbaOrigin {
	t.Helper()
	origin := newWBAOrigin(t)
	if revoked == nil {
		origin.setWBA(marshalWBA(jwks...))
		return origin
	}
	revURL := origin.revocationURL()
	origin.setWBA(harness.ProtoJSON(&forav1.WBAFile{Keys: jwks, RevocationUrl: &revURL}))
	origin.setRevocation(marshalRevocation(wbaAnchor, revoked...))
	return origin
}
