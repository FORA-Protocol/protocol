package resolvers_test

// The issuer origin the entitlement key resolver tests serve: a stack.Origin on port 443
// that serves an entitlement key directory and its revocation list. It sits in a file
// that declares no test (ADR-003 rule 5).

import (
	"crypto/ed25519"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// newIssuerOrigin starts an issuer origin, publisher.fora.test unless opts name another.
// It serves on port 443, so the test that takes one does not call t.Parallel.
func newIssuerOrigin(t *testing.T, opts ...harness.Option) *stack.Origin {
	t.Helper()
	all := append([]harness.Option{harness.Named("publisher")}, opts...)
	return stack.NewOrigin(t, append(all, harness.OnPort443())...)
}

// entitlementResolver is the resolver a test reads the issuer through, trusting the
// run's test CA, with its clock now and its diagnostics in logs, or dropped when logs
// is nil.
func entitlementResolver(o *stack.Origin, now func() time.Time, logs *harness.Logs) *resolvers.EntitlementKeyResolver {
	return resolvers.NewEntitlementKeyResolver(resolvers.EntitlementKeyResolverOptions{
		WBAKeyResolverOptions: resolvers.WBAKeyResolverOptions{RootCAs: o.Trust, Now: now, Logger: logs.Logger()},
	})
}

// issuerKey is the key name names as an entitlement key directory lists it, valid an
// hour either side of wbaAnchor.
func issuerKey(t *testing.T, name string) (ed25519.PrivateKey, *forav1.JsonWebKey) {
	t.Helper()
	k := harness.Key(t, name)
	return k.Private, stack.EntitlementKey(t, k, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
}

// servedIssuer starts an issuer origin (newIssuerOrigin) that lists the key name names
// (issuerKey) and serves an empty revocation list.
func servedIssuer(
	t *testing.T,
	name string,
	opts ...harness.Option,
) (*stack.Origin, ed25519.PrivateKey, *forav1.JsonWebKey) {
	t.Helper()
	o := newIssuerOrigin(t, opts...)
	priv, jwk := issuerKey(t, name)
	o.ListEntitlementKeys(jwk)
	o.Revocations(stack.RevocationList(wbaAnchor))
	return o, priv, jwk
}
