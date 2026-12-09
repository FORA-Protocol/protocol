package resolvers_test

// Structural guard (moved from sdk/go/helpers with the fetching resolvers): the
// JWKS decode path must use go-jose's jose.JSONWebKeySet, not a hand-rolled
// OKP/Ed25519 match + raw base64url decode of the JWK `x` member, nor a JWK struct
// of its own. The well-known key face, its read (fetchJWKS) and its key extraction
// (ed25519KeysFromJWKS), lives in wellknownkeyresolver.go, in this L2 package.

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/guardscan"
)

func TestLibraryAdoptionGuard_KeyResolverUsesGoJoseJWKS(t *testing.T) {
	// The JWKS decode must go through go-jose, not a hand-rolled kty match, x decode or
	// JWK struct.
	guardscan.Site{
		File: "wellknownkeyresolver.go",
		Forbidden: []string{
			`strings.EqualFold(k.Kty, "OKP")`,         // manual kty match
			"base64.RawURLEncoding.DecodeString(k.X)", // manual JWK x decode
			"Kty string `json:\"kty\"`",
			"Crv string `json:\"crv\"`",
			"X   string `json:\"x\"`",
		},
		Required: []string{"jose.JSONWebKeySet"},
	}.Check(t)
}
