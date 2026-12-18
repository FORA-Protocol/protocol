package helpers

// The test that emits the -01 Signature-Agent corpus and fails when a committed file
// drifts from it. It is alone in this file so that the file holding the builders it
// calls declares no test, and the case tables beside it may share them (ADR-003 rule
// 5).

import (
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestGenerateWBASignatureAgentVectors emits the -01 Signature-Agent corpus and is
// its own drift gate.
func TestGenerateWBASignatureAgentVectors(t *testing.T) {
	doc := wbaSignatureAgentDoc{
		Draft:   "draft-ietf-webbotauth-httpsig-protocol-01",
		Vectors: buildWBASignatureAgentVectors(t),
		Signer:  buildWBASignerVectors(t),
		Origin:  buildWBAOriginVectors(t),
	}
	path := filepath.Join("testdata", wbaSignatureAgentVectorsFile)
	vectorio.Require(t, path, doc)
}
