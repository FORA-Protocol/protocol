package resolvers

// The plaintext loopback origins the tests of the environment switches read. No peer of
// the peer network serves plaintext, and those tests are of the switches that let a client
// dial one. The file declares no test, so every test file of the package may use it
// (ADR-003 rule 5).

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// plainOrigin starts a plaintext server on loopback that answers 200. It fails its test if
// it is dialled, unless the test calls Dialled.
func plainOrigin(t *testing.T) *harness.Blocked {
	t.Helper()
	return harness.NewBlocked(t, harness.Plain(), harness.Responding(harness.Bytes(nil)))
}

// plainAnswering starts a plaintext loopback origin that answers every request with status,
// body and contentType, and counts as dialled. An empty contentType sends none, and the
// server sniffs none either: it would otherwise make the no-header case record a header
// after all.
func plainAnswering(t *testing.T, status int, body, contentType string) *harness.Blocked {
	t.Helper()
	answer := harness.Bytes([]byte(body)).WithStatus(status)
	if contentType != "" {
		answer = answer.WithHeader("Content-Type", contentType)
	} else {
		answer = answer.WithoutContentType()
	}
	srv := harness.NewBlocked(t, harness.Plain(), harness.Responding(answer))
	srv.Dialled()
	return srv
}
