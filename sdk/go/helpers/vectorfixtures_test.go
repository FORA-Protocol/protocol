package helpers

import (
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// seedPublicB64 is the public key seed derives, base64url without padding.
func seedPublicB64(seed []byte) string {
	_, pub := harness.KeyFromSeedBytes(seed).Pair()
	return b64urlNoPad(pub)
}

// vectorRequest decodes the body of the vector called name and builds its request,
// with no header set (vectorio.NewRequest).
func vectorRequest(t *testing.T, name, method, url, bodyHex string) (*http.Request, []byte) {
	t.Helper()
	req, body, err := vectorio.NewRequest(method, url, bodyHex)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return req, body
}
