package resolvers_test

// Golden-vector emitter for the revocation-evaluation corpus.
//
// A WBA directory that sets revocation_url promises a revocation list, and a consumer
// polls it and rejects a signature whose key thumbprint is in the set. A consumer that
// cannot read that list has not evaluated revocation, so it hands out no key: it fails
// closed, and the refusal carries the token revocation_unevaluated. Profile 1.1 keeps
// every list on its directory's origin: a revocation_url on another host makes the
// directory a discovery failure, refused the same way, while a directory that sets none
// resolves. The off-origin row serves its list on that other host, so the list's origin
// is the row's one fault (ADR-002 rule 9). A later list replaces the one held, and as_of
// is optional in KeyRevocationList, so a list replaces the one held whenever either
// carries none: the replaced_without_as_of row serves a list with as_of that names the
// key, then one without as_of that names nothing, and the as_of_after_none row a list
// without as_of that names the key, then one with as_of that names nothing. The key
// resolves once the resolver has read the second list. These rows refuse nothing, so
// they carry no fault.
//
// Each row is one directory read by one resolver. Go is the oracle: the emitter drives
// the real resolvers against peers that serve the directory and, when the row says so,
// the list, and records what each did. It fails when that differs from the intent below.
// `go test` asserts the committed file matches a fresh emit; a mismatch leaves a .got file
// beside the corpus (vectorio.Check).

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func revocationEvaluationCases() []revocationEvaluationVector {
	const unevaluated = "refused:revocation_unevaluated"
	out := make([]revocationEvaluationVector, 0, 12)
	for _, face := range []string{faceWBAKey, faceOfferKey} {
		for _, c := range []struct{ url, list, want string }{
			{urlNone, listServed, vectorio.Accepted},
			{urlAnchored, listServed, vectorio.Accepted},
			{urlAnchored, listMissing, unevaluated},
			{urlUnanchored, listServed, unevaluated},
			{urlAnchored, listReplaced, vectorio.Accepted},
			{urlAnchored, listAsOfAdded, vectorio.Accepted},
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
	emitFaceRows(t, "revocation-evaluation-vectors.json",
		"Whether a resolver hands out the key a directory lists, for a directory that sets no "+
			"revocation_url, one on its own origin (anchored) or one on another host (unanchored), and a "+
			"list that is served, unreadable, or served naming the key and then replaced by a list that "+
			"names nothing, one of the two without as_of. A list that cannot be read, or one off the "+
			"directory's origin even when that host serves it, leaves revocation unevaluated, and the "+
			"resolver refuses with revocation_unevaluated. as_of is optional, so a list replaces the "+
			"list held whenever either carries none, and the key resolves once the resolver has read it.",
		revocationEvaluationCases(), resolveUnderRevocation)
}
