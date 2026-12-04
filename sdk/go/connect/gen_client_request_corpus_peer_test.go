//go:build peernet

package connect_test

// The test that emits the client-request corpus and fails when the committed file drifts
// from it. It is alone in this file so that the file holding the builders it calls
// declares no test, and the replay may share them (ADR-003 rule 5).

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestPeerGenerateClientRequestVectors emits the client-request golden corpus.
func TestPeerGenerateClientRequestVectors(t *testing.T) {
	doc := map[string]any{
		"note": "Where each client verb sends and what it stamps, captured from the real " +
			"Go client. The body's BYTES are deliberately not pinned: Go serializes " +
			"through protojson and the JSON clients build the object directly, so the " +
			"same message legitimately renders differently.",
		"vectors": buildClientRequestVectors(t),
	}
	vectorio.Require(t, clientRequestVectorsPath, doc)
}
