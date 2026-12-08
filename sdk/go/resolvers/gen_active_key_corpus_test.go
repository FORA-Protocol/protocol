package resolvers_test

// The test that emits the active-key corpus and fails when a committed file drifts from
// it. It is alone in this file so that the file holding the builders it calls declares
// no test, and the case tables beside it may share them (ADR-003 rule 5).

import (
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestGenerateActiveKeyVector emits the active-key golden vector. It asserts the committed
// file is byte-identical to a fresh emit; a mismatch leaves a .got file beside the corpus
// (vectorio.Check).
func TestGenerateActiveKeyVector(t *testing.T) {
	t.Parallel()
	corpus := buildActiveKeyCorpus(t)
	path := filepath.Join("testdata", "active-ed25519-key-vectors.json")

	vectorio.Require(t, path, corpus)
}
