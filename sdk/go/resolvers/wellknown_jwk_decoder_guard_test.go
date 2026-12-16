package resolvers_test

// Structural guard: every read that takes a key set's keys one at a time, the well-known
// key face's JWK Set read and the Web Bot Auth directory read, decodes each key through
// the one JWK decoder the directory readers share (decodeJWK, over wbaPublicKey), so it
// refuses the keys they refuse, a key of low order included, and decides each key on
// its own. Neither unmarshals the set through go-jose's jose.JSONWebKeySet or as one
// generated message, which fails the whole set on one key it cannot read, and neither
// holds a hand-written kty match, x decode or JWK struct of its own. The well-known face,
// its read (fetchJWKS) and its key extraction (ed25519KeysFromJWKS), lives in
// wellknownkeyresolver.go; the directory read (fetchWBAFile) in directorykeys.go.

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/guardscan"
)

func TestKeySetReadsDecodeEachKeyThroughTheOneJWKDecoder(t *testing.T) {
	forbidden := []string{
		"jose.JSONWebKeySet",                      // whole-set unmarshal
		"Unmarshal(f.body, &file)",                // the directory as one message
		"Unmarshal(f.body, file)",                 // the same, through a pointer
		`strings.EqualFold(k.Kty, "OKP")`,         // manual kty match
		"base64.RawURLEncoding.DecodeString(k.X)", // manual JWK x decode
		"Kty string `json:\"kty\"`",
		"Crv string `json:\"crv\"`",
		"X   string `json:\"x\"`",
	}
	for _, file := range []string{"wellknownkeyresolver.go", "directorykeys.go"} {
		guardscan.Site{File: file, Forbidden: forbidden, Required: []string{"decodeJWK(raw)"}}.Check(t)
	}
}
