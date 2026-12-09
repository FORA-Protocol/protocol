package resolvers_test

// The key documents the resolver tests serve: a Web Bot Auth key directory and a key
// revocation list, which a stack.Origin serves (Directory, Revocations), and a JWK Set
// (jwksAnswer). They sit in a file that declares no test, so every test file of the
// package may use them (ADR-003 rule 5).

import (
	"crypto/ed25519"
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

// jwksAnswer is the key set of keys as a well-known endpoint serves it. RFC 7517
// member names are lowercase (kty/crv/x/kid). The json tags are required: go-jose
// parses JWK members case-sensitively, so a tag-less struct (capitalized
// "Kty"/"Crv"/"X") produces a non-RFC document that a spec-conformant parser
// rejects. The prior hand-rolled decoder accepted it via Go's case-insensitive
// struct-tag matching — a leniency bug, not a contract; a real well-known endpoint
// emits lowercase members.
func jwksAnswer(keys map[string]ed25519.PublicKey) harness.Answer {
	type jwk struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
	}
	doc := struct {
		Keys []jwk `json:"keys"`
	}{}
	for kid, pub := range keys {
		doc.Keys = append(doc.Keys, jwk{kid, "OKP", "Ed25519", base64.RawURLEncoding.EncodeToString(pub)})
	}
	return harness.JSON(doc)
}
