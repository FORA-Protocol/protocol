package resolvers_test

// Go replay of the revocation-evaluation corpus (revocation-evaluation-vectors.json),
// through the public resolvers, one subtest per row named by its pointer. The rows serve
// their directories on port 443, so they run one at a time.

import "testing"

func TestRevocationEvaluationCorpusReplay(t *testing.T) {
	replayFaceRows(t, "revocation-evaluation", "revocation-evaluation-vectors.json", resolveUnderRevocation)
}
