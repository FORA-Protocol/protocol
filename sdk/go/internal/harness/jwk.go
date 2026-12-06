package harness

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// JWK is the Ed25519 signing key pub as a key directory lists it, valid over
// [notBefore, notAfter).
func JWK(pub ed25519.PublicKey, notBefore, notAfter time.Time) *forav1.JsonWebKey {
	return &forav1.JsonWebKey{
		Kty:       "OKP",
		Crv:       "Ed25519",
		Use:       "sig",
		Alg:       "EdDSA",
		X:         base64.RawURLEncoding.EncodeToString(pub),
		NotBefore: Instant(notBefore),
		NotAfter:  Instant(notAfter),
	}
}

// Instant renders t as a document and a corpus state an instant: RFC 3339 in UTC, to
// the second.
func Instant(t time.Time) string { return t.UTC().Format(time.RFC3339) }
