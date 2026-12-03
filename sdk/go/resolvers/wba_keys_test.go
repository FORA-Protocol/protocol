package resolvers_test

// The reference instant and the signing keys the WBA key-resolver tests and the
// active-key corpus share. They sit in a file that declares no test, so both may use
// them (ADR-003 rule 5).

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// wbaAnchor is the reference instant all tests use, chosen well within the
// validity windows emitted by newSigningKey.
var wbaAnchor = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

// newSigningKey returns a deterministic Ed25519 private key plus its proto JWK,
// valid over [notBefore, notAfter). The key bytes are derived from the seed
// string so the same seed always yields the same key across test runs. Keys
// carry no kid — they are identified by RFC 7638 thumbprint.
func newSigningKey(seed string, notBefore, notAfter time.Time) (ed25519.PrivateKey, *forav1.JsonWebKey) {
	raw := make([]byte, ed25519.SeedSize)
	copy(raw, []byte(seed))
	priv, pub := vectorio.KeyFromSeed(raw)
	registerDirectoryKey(priv)
	jwk := &forav1.JsonWebKey{
		Kty:       "OKP",
		Crv:       "Ed25519",
		Use:       "sig",
		Alg:       "EdDSA",
		X:         base64.RawURLEncoding.EncodeToString(pub),
		NotBefore: notBefore.UTC().Format(time.RFC3339),
		NotAfter:  notAfter.UTC().Format(time.RFC3339),
	}
	return priv, jwk
}

// mustThumbprint is the RFC 7638 thumbprint of pub, the SDK's (helpers.Thumbprint),
// through vectorio.Thumbprint, which fails the test on error.
func mustThumbprint(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	return vectorio.Thumbprint(t, helpers.Thumbprint, pub)
}
