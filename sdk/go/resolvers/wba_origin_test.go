package resolvers_test

// The key documents the resolver tests serve: a Web Bot Auth key directory and a key
// revocation list, which a stack.Origin serves (Directory, Revocations), and a JWK Set
// (jwksAnswer). They sit in a file that declares no test, so every test file of the
// package may use them (ADR-003 rule 5).

import (
	"encoding/base64"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// marshalWBA serializes a WBAFile (carrying keys) as canonical protojson.
func marshalWBA(keys ...*forav1.JsonWebKey) []byte {
	return harness.ProtoJSON(&forav1.WBAFile{Keys: keys})
}

// marshalWBAWithRevocation serializes a WBAFile carrying keys and a
// revocation_url pointing at revURL.
func marshalWBAWithRevocation(jwk *forav1.JsonWebKey, revURL string) []byte {
	return harness.ProtoJSON(&forav1.WBAFile{Keys: []*forav1.JsonWebKey{jwk}, RevocationUrl: &revURL})
}

// marshalRevocation serializes a KeyRevocationList as canonical protojson.
func marshalRevocation(asOf time.Time, revoked ...string) []byte {
	return harness.ProtoJSON(stack.RevocationList(asOf, revoked...))
}

// jwksAnswer is the JWK Set of keys, in the order given, as a well-known endpoint serves
// it: the set's keys member rendered as the protocol renders a JsonWebKey, under
// application/json.
func jwksAnswer(keys ...*forav1.JsonWebKey) harness.Answer {
	return harness.Bytes(harness.ProtoJSON(&forav1.WBAFile{Keys: keys})).WithHeader("Content-Type", "application/json")
}

// ed25519Member is the JWK Set member of pub under kid: an OKP Ed25519 key whose x is the
// base64url of pub.
func ed25519Member(kid string, pub []byte) *forav1.JsonWebKey {
	return &forav1.JsonWebKey{Kid: &kid, Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(pub)}
}
