package helpers

// License-term golden-vector emitter.
//
// The sdk/ts and sdk/python ports of the ingest-tier checks — token folding and
// alias resolution, term normalisation, registry membership, the per-term
// verdict and the composed per-entry verdict — assert byte-parity against this
// Go oracle. Every expected value is DERIVED by calling the REAL Go face, never
// hand-typed, exactly as gen_util_vectors_test.go derives the scopes and money
// corpora.
//
// Like TestGenerateVectors this test only compares: a mismatch leaves a .got file beside
// the stale corpus (vectorio.Require). It is TEST INFRASTRUCTURE, not the code under test.

import (
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestGenerateLicenseTermVectors emits the license-term golden corpus. It only compares; a
// mismatch leaves a .got file beside the corpus (vectorio.Check).
func TestGenerateLicenseTermVectors(t *testing.T) {
	doc := map[string]any{
		"note": "Go-emitted oracle for the ingest-tier license-term checks. fold: CanonicalRestrictionToken; " +
			"normalize: NormalizeLicenseTerm (idempotent); known: KnownRestrictionToken; validate: ValidateLicenseTerm over " +
			"canonical terms; entry: ValidateResourceEntry (wire tier over the raw entry, then the ingest tier over a " +
			"canonicalised copy). Messages are the exact strings the Exchange puts in PushResourcesResponse.warnings. " +
			"Regenerate with scripts/vectors.sh.",
		"fold":      buildLTFoldVectors(),
		"normalize": buildLTNormalizeVectors(t),
		"known":     buildLTKnownVectors(),
		"validate":  buildLTValidateVectors(t),
		"entry":     buildLTEntryVectors(t),
	}
	path := filepath.Join("testdata", filepath.Base(licenseTermVectorsPath))
	vectorio.Require(t, path, doc)
}
