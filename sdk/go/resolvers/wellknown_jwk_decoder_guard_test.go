package resolvers_test

// Structural guard: the well-known key face decodes each key of its JWK Set through the
// one JWK decoder the directory readers share (decodeJWK, over wbaPublicKey), so it
// refuses the keys they refuse, a key of low order included, and decides each key on
// its own. It does not unmarshal the set through go-jose's jose.JSONWebKeySet, which
// fails the whole set on one key it cannot read, and it holds no hand-written kty match,
// x decode or JWK struct of its own. The face, its read (fetchJWKS) and its key
// extraction (ed25519KeysFromJWKS), lives in wellknownkeyresolver.go.

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/guardscan"
)

func TestWellKnownKeyResolverDecodesEachKeyThroughTheOneJWKDecoder(t *testing.T) {
	guardscan.Site{
		File: "wellknownkeyresolver.go",
		Forbidden: []string{
			"jose.JSONWebKeySet",                      // whole-set unmarshal
			`strings.EqualFold(k.Kty, "OKP")`,         // manual kty match
			"base64.RawURLEncoding.DecodeString(k.X)", // manual JWK x decode
			"Kty string `json:\"kty\"`",
			"Crv string `json:\"crv\"`",
			"X   string `json:\"x\"`",
		},
		Required: []string{"decodeJWK(raw)"},
	}.Check(t)
}
