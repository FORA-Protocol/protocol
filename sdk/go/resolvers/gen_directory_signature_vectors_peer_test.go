package resolvers_test

// Golden-vector emitter for the directory-signature corpus.
//
// WG-01 Appendix B.1 RECOMMENDS that a key directory's response be signed by the keys it
// lists. A FORA verifier uses every key a directory lists whether or not the response is
// signed, and does not check a response signature that is present, so a stale or invalid
// one is not refused either. Each row is one directory read by one resolver, with one
// fault in its response signature, and the resolver hands out the listed key all the
// same: one the response carries no signature by, one whose signature is stale or does
// not verify, and one listed beside a key that signed the response when it did not.
//
// Go is the oracle: the emitter drives the real resolvers against a peer that serves the
// directory, and fails when what each did differs from the intent below. `go test`
// asserts the committed file matches a fresh emit; a mismatch leaves a .got file beside
// the corpus (vectorio.Check).

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func directorySignatureCases() []directorySignatureVector {
	responses := []string{responseUnsigned, responseStale, responseInvalid, responseSignedByOther}
	out := make([]directorySignatureVector, 0, 2*len(responses))
	for _, face := range []string{faceWBAKey, faceOfferKey} {
		for _, response := range responses {
			out = append(out, directorySignatureVector{
				Name: face + "/" + response, Face: face, Response: response, Outcome: vectorio.Accepted,
			})
		}
	}
	return out
}

// TestPeerGenerateDirectorySignatureVectors emits the directory-signature golden corpus.
func TestPeerGenerateDirectorySignatureVectors(t *testing.T) {
	t.Parallel()
	emitFaceRows(t, "directory-signature-vectors.json",
		"Whether a resolver hands out the key a directory lists when the directory's response "+
			"carries no response signature (unsigned); one signed by the listed key for a window that "+
			"ended an hour before the resolver's clock (stale_signature); one signed by the listed key "+
			"for another authority, so it does not verify (invalid_signature); or when the directory "+
			"lists a second key, which signed the response, and the key resolved did not "+
			"(signed_by_other_key). A verifier uses every listed key and does not check a response "+
			"signature, so each resolves.",
		directorySignatureCases(), resolveUnderResponseSignature)
}
