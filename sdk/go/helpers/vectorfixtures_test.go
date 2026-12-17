package helpers

import "github.com/FORA-Protocol/protocol/sdk/go/internal/harness"

// seedPublicB64 is the public key seed derives, base64url without padding.
func seedPublicB64(seed []byte) string {
	_, pub := harness.KeyFromSeedBytes(seed).Pair()
	return b64urlNoPad(pub)
}
