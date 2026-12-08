package resolvers_test

// Structural guard (moved from sdk/go/helpers with the fetching resolvers): the
// JWKS decode path must use go-jose's jose.JSONWebKeySet, not a hand-rolled
// OKP/Ed25519 match + raw base64url decode of the JWK `x` member. The well-known
// key face lives in wellknownkeyresolver.go (ed25519KeysFromJWKS) and the shared
// wellKnownDoc.Keys struct in endpointresolver.go, both in this L2 package.

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/guardscan"
)

func TestLibraryAdoptionGuard_KeyResolverUsesGoJoseJWKS(t *testing.T) {
	// The JWKS decode must go through go-jose, not a hand-rolled kty match / x decode.
	guardscan.Site{
		File: "wellknownkeyresolver.go",
		Forbidden: []string{
			`strings.EqualFold(k.Kty, "OKP")`,         // manual kty match
			"base64.RawURLEncoding.DecodeString(k.X)", // manual JWK x decode
		},
		Required: []string{"jose.JSONWebKeySet"},
	}.Check(t)

	// The hand-rolled JWK struct the key face decodes lives in the shared
	// wellKnownDoc.Keys in endpointresolver.go — it must keep only the scalar
	// manifest members (Ver, Endpoint) and promote the go-jose key set.
	guardscan.Site{
		File: "endpointresolver.go",
		Forbidden: []string{
			"Kty string `json:\"kty\"`",
			"Crv string `json:\"crv\"`",
			"X   string `json:\"x\"`",
		},
	}.Check(t)
}
