package helpers

// The test that emits the multi-signature corpus and fails when a committed file drifts
// from it. It is alone in this file so that the file holding the builders it calls
// declares no test, and the case tables beside it may share them (ADR-003 rule 5).

import (
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestGenerateMultisigChainVectors renders the multi-signature golden corpus and, like
// TestGenerateVectors, only compares: a mismatch leaves a .got file beside it (vectorio.Require).
func TestGenerateMultisigChainVectors(t *testing.T) {
	vectors := buildMultisigChainVectors(t)
	for _, v := range vectors {
		verifyMultisigChainVector(t, v)
	}
	path := filepath.Join("testdata", "multisig-chain-vectors.json")
	doc := map[string]any{"vectors": vectors}

	vectorio.Require(t, path, doc)
}
