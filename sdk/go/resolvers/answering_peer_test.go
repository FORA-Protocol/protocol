package resolvers

// The peer that answers a content read with one fixed answer, which the content-leg
// corpus emitter and its replay share. The file declares no test, so every test file of
// the package may use it (ADR-003 rule 5).

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// answeringPeer starts a peer that answers every request with status, body and
// contentType. An empty contentType sends none, and the server sniffs none either: it
// would otherwise make the no-header case record a header after all.
func answeringPeer(t *testing.T, status int, body, contentType string) *harness.Peer {
	t.Helper()
	answer := harness.Bytes([]byte(body)).WithStatus(status)
	if contentType != "" {
		answer = answer.WithHeader("Content-Type", contentType)
	} else {
		answer = answer.WithoutContentType()
	}
	peer := harness.NewPeer(t)
	peer.Answer(answer)
	return peer
}
