package resolvers_test

// The reference instant and the signing keys the WBA key-resolver tests and the
// active-key corpus share. They sit in a file that declares no test, so both may use
// them (ADR-003 rule 5).

import (
	"crypto/ed25519"
	"crypto/x509"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// wbaAnchor is the reference instant all tests use, chosen well within the
// validity windows emitted by newSigningKey.
var wbaAnchor = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

// newSigningKey returns a deterministic Ed25519 private key plus its proto JWK,
// valid over [notBefore, notAfter). The key bytes are derived from the seed
// string so the same seed always yields the same key across test runs. Keys
// carry no kid — they are identified by RFC 7638 thumbprint.
func newSigningKey(seed string, notBefore, notAfter time.Time) (ed25519.PrivateKey, *forav1.JsonWebKey) {
	priv, jwk := newUnsignedKey(seed, notBefore, notAfter)
	stack.RegisterDirectoryKey(priv)
	return priv, jwk
}

// newUnsignedKey is newSigningKey for a key no served directory is signed by, though a
// directory lists it: stack.NewDirectoryResponse leaves it out of the response signature.
func newUnsignedKey(seed string, notBefore, notAfter time.Time) (ed25519.PrivateKey, *forav1.JsonWebKey) {
	raw := make([]byte, ed25519.SeedSize)
	copy(raw, []byte(seed))
	priv, pub := harness.KeyFromSeedBytes(raw).Pair()
	return priv, harness.JWK(pub, notBefore, notAfter)
}

// mustThumbprint is the RFC 7638 thumbprint of pub, the SDK's (helpers.Thumbprint),
// through stack.Thumbprint, which fails the test on error.
func mustThumbprint(t testing.TB, pub ed25519.PublicKey) string {
	t.Helper()
	return stack.Thumbprint(t, harness.KeyPair{Public: pub})
}

// wbaResolver builds the key resolver every WBA test starts from: it trusts the
// trusted roots and reads the clock as wbaAnchor.
func wbaResolver(trust *x509.CertPool) *resolvers.WBAKeyResolver {
	return wbaResolverTTL(trust, 0, func() time.Time { return wbaAnchor })
}

// wbaResolverTTL is wbaResolver with its own directory cache TTL and clock; a zero
// ttl keeps the SDK's default.
func wbaResolverTTL(trust *x509.CertPool, ttl time.Duration, now func() time.Time) *resolvers.WBAKeyResolver {
	return resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{
		RootCAs: trust,
		TTL:     ttl,
		Now:     now,
	})
}

// activeWindowJWK / expiredWindowJWK / futureWindowJWK build a directory JWK
// member for the given x whose validity window straddles (or excludes) wbaAnchor.
func activeWindowJWK(seed string) (ed25519.PublicKey, *forav1.JsonWebKey) {
	priv, jwk := newSigningKey(seed, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	return priv.Public().(ed25519.PublicKey), jwk
}

func expiredWindowJWK(seed string) *forav1.JsonWebKey {
	_, jwk := newSigningKey(seed, wbaAnchor.Add(-2*time.Hour), wbaAnchor.Add(-time.Hour))
	return jwk
}

func futureWindowJWK(seed string) *forav1.JsonWebKey {
	_, jwk := newSigningKey(seed, wbaAnchor.Add(time.Hour), wbaAnchor.Add(2*time.Hour))
	return jwk
}

// longWindowJWK is window-active at wbaAnchor with a FAR not_after (anchor +
// 1000h), so a with-expiry test can assert a not_after distinct from the short
// activeWindowJWK bound.
func longWindowJWK(seed string) (ed25519.PublicKey, *forav1.JsonWebKey) {
	priv, jwk := newSigningKey(seed, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(1000*time.Hour))
	return priv.Public().(ed25519.PublicKey), jwk
}

// naiveBoundsJWK builds a directory JWK whose validity bounds carry NO UTC
// offset. The span (11:00..13:00) straddles wbaAnchor (12:00Z), so a parser that
// wrongly accepted an offset-less bound would treat the key as active;
// time.Parse(time.RFC3339) rejects it, so the key is inactive (fail closed).
func naiveBoundsJWK(seed string) *forav1.JsonWebKey {
	_, jwk := newSigningKey(seed, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	jwk.NotBefore = "2026-05-01T11:00:00"
	jwk.NotAfter = "2026-05-01T13:00:00"
	return jwk
}

func wbaDirectory(keys ...*forav1.JsonWebKey) *forav1.WBAFile {
	return &forav1.WBAFile{Keys: keys}
}
