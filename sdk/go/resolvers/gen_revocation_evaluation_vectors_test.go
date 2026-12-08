package resolvers_test

// Golden-vector emitter for the revocation-evaluation corpus.
//
// A WBA directory that sets revocation_url promises a revocation list, and a consumer
// polls it and rejects a signature whose key thumbprint is in the set. A consumer that
// cannot read that list has not evaluated revocation, so it hands out no key: it fails
// closed, and the refusal carries the token revocation_unevaluated. A revocation_url on
// another host than the directory's names no channel (a list named anywhere else revokes
// nothing), so such a directory resolves whether or not that list can be read, and so
// does a directory that sets none.
//
// Each row is one directory read by one resolver. Go is the oracle: the emitter drives
// the real resolvers against peers that serve the directory and, when the row says so,
// the list, and records what each did. It fails when that differs from the intent below.
// `go test` asserts the committed file matches a fresh emit; a mismatch leaves a .got file
// beside the corpus (vectorio.Check).

import (
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func revocationEvaluationCases() []revocationEvaluationVector {
	const unevaluated = "refused:revocation_unevaluated"
	out := make([]revocationEvaluationVector, 0, 8)
	for _, face := range []string{faceWBAKey, faceOfferKey} {
		for _, c := range []struct{ url, list, want string }{
			{urlNone, listServed, vectorio.Accepted},
			{urlAnchored, listServed, vectorio.Accepted},
			{urlAnchored, listMissing, unevaluated},
			{urlUnanchored, listMissing, vectorio.Accepted},
		} {
			out = append(out, revocationEvaluationVector{
				Name: face + "/" + c.url + "/" + c.list, Face: face, RevocationURL: c.url, List: c.list,
				Outcome: c.want,
			})
		}
	}
	return out
}

// TestPeerGenerateRevocationEvaluationVectors emits the revocation-evaluation golden corpus.
func TestPeerGenerateRevocationEvaluationVectors(t *testing.T) {
	cases := revocationEvaluationCases()
	vectors := make([]revocationEvaluationVector, 0, len(cases))
	for _, c := range cases {
		want := c.Outcome
		t.Run(c.Name, func(t *testing.T) { c.Outcome = resolveUnderRevocation(t, c) })
		if c.Outcome != want {
			t.Fatalf("%s: the Go oracle gave %q, intended %q", c.Name, c.Outcome, want)
		}
		vectors = append(vectors, c)
	}
	vectorio.Require(t, filepath.Join("testdata", "revocation-evaluation-vectors.json"), map[string]any{
		"note": "Whether a resolver hands out the key a directory lists, for a directory that sets no " +
			"revocation_url, one on its own host (anchored) or one on another host (unanchored), and a " +
			"list that is served or unreadable. An anchored list that cannot be read leaves revocation " +
			"unevaluated and the resolver refuses with revocation_unevaluated; an unanchored one names " +
			"no channel.",
		"vectors": vectors,
	})
}
