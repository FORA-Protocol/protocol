package harness

import (
	"crypto/ed25519"
	"encoding/base64"
)

// SignCompactRaw signs header and payload, exactly as given, with key as a compact JWS:
// base64url of each, joined by ".", then the Ed25519 signature over that input. It
// writes bytes no SDK signer emits (a duplicate member, trailing text after the object,
// a b64 parameter, a payload that is not an object), and the signature is valid over
// them, so only the token's syntax checks can refuse it.
func SignCompactRaw(key ed25519.PrivateKey, header, payload string) string {
	enc := base64.RawURLEncoding
	input := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(payload))
	return input + "." + enc.EncodeToString(ed25519.Sign(key, []byte(input)))
}
