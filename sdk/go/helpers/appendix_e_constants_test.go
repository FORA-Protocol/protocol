package helpers

// What the Appendix E vectors of the draft name: the source, the request, the keyids and
// the Ed25519 key.

import (
	"net/http"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

const (
	appendixEDraft    = "draft-ietf-webbotauth-httpsig-protocol-01"
	appendixEDraftURL = "https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.txt"
	// The Appendix F.3 file at the upstream commit it was copied from, and the
	// SHA-256 of its bytes, which the emitter checks the vendored copy against.
	appendixF3URL = "https://github.com/cloudflare/web-bot-auth/blob/" +
		"ce5e54fd7e05dd8ae14fd56198cfcba7acb6082e/packages/web-bot-auth/test/test_data/web_bot_auth_architecture_v2.json"
	appendixF3SHA256 = "d0c8dbb7631dcc22639d12318af2b1ac0a339e4fa5aa4ef6df67ca45b0094576"
	appendixF3Path   = "testdata/third_party/web-bot-auth/web_bot_auth_architecture_v2.json"

	// RFC 9421 Appendix B.2's test-request, the request the draft signs. Only its
	// authority is covered.
	appendixEMethod = http.MethodPost
	appendixEURL    = "https://example.com/foo?param=Value&Pet=dog"
	// The F.3 file names a target URL and no method; only the authority is covered.
	appendixF3Method = http.MethodGet

	// Inside every request vector's window, including the one-hour legacy ones.
	appendixENow = int64(1735689700)
)

// The keyids the draft's vectors name: the RFC 7638 thumbprints of the RFC 9421
// Appendix B.1.2 RSA-PSS key and the Appendix B.1.4 Ed25519 key.
const (
	appendixRSAKeyID = "oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA"
	appendixEdKeyID  = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"
)

// appendixEdPub is the RFC 9421 Appendix B.1.4 Ed25519 public key, the key the
// draft's Ed25519 vectors are signed with, base64url without padding.
func appendixEdPub() string {
	return seedPublicB64(harness.SeedBytes(vectorio.RFC9421SeedHex))
}
