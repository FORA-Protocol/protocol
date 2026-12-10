package resolvers_test

// Golden-vector emitter for the directory-key-read corpus.
//
// A resolver reads a key directory as a key set and decides each key in it on its own: a
// key whose members do not have their JsonWebKey types, or that the SDK's one JWK decoder
// refuses, does not count, and the directory's other keys still do. A body that is not a
// key set is a discovery failure, and none of its keys counts. Each row serves one
// directory with one fault, listed before or beside a valid key: a key whose x is a
// number, a key that encodes a point of low order, a keys member that is the valid key
// itself rather than an array, and a revocation_url that is a number.
//
// Go is the oracle: the emitter drives the real resolvers against a peer that serves the
// directory, and fails when what each did differs from the intent below. `go test`
// asserts the committed file matches a fresh emit; a mismatch leaves a .got file beside
// the corpus (vectorio.Check).

import (
	"encoding/json"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// The faults a directory-key-read row serves, one per row.
const (
	readMistypedKey           = "mistyped_key_beside_valid"
	readLowOrderKey           = "low_order_key_beside_valid"
	readKeysNotArray          = "keys_not_array"
	readMistypedRevocationURL = "mistyped_revocation_url"
)

// jwkMember is k as a directory serves it, a JSON object, so a row can change one member.
func jwkMember(t *testing.T, k *forav1.JsonWebKey) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(harness.ProtoJSON(k), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func directoryKeyReadCases(t *testing.T) []directoryKeyReadVector {
	window := func(pub []byte) map[string]any {
		return jwkMember(t, harness.JWK(pub, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour)))
	}
	valid := harness.Key(t, "directory-key-read").Public
	validKey := window(valid)
	mistyped := window(harness.Key(t, "directory-key-read-mistyped").Public)
	mistyped["x"] = 12345
	directories := []struct {
		fault, outcome string
		body           map[string]any
	}{
		{readMistypedKey, vectorio.Accepted, map[string]any{"keys": []any{mistyped, validKey}}},
		{readLowOrderKey, vectorio.Accepted, map[string]any{"keys": []any{window(harness.LowOrderKey()), validKey}}},
		{readKeysNotArray, vectorio.Outcome("document_unavailable"), map[string]any{"keys": validKey}},
		{
			readMistypedRevocationURL, vectorio.Outcome("document_unavailable"),
			map[string]any{"keys": []any{validKey}, "revocation_url": 443},
		},
	}
	out := make([]directoryKeyReadVector, 0, 2*len(directories))
	for _, face := range []string{faceWBAKey, faceOfferKey} {
		for _, d := range directories {
			out = append(out, directoryKeyReadVector{
				Name: face + "/" + d.fault, Face: face, Directory: d.body,
				Resolved: validKey["x"].(string), Outcome: d.outcome,
			})
		}
	}
	return out
}

// TestPeerGenerateDirectoryKeyReadVectors emits the directory-key-read golden corpus.
func TestPeerGenerateDirectoryKeyReadVectors(t *testing.T) {
	t.Parallel()
	emitFaceRows(t, "directory-key-read-vectors.json",
		"Whether a resolver hands out the valid key a key directory lists when the directory, "+
			"served as is, has one fault: another key listed first whose x is a number "+
			"(mistyped_key_beside_valid) or that encodes a point of low order "+
			"(low_order_key_beside_valid); a keys member that is the valid key itself rather than "+
			"an array (keys_not_array); or a revocation_url that is a number "+
			"(mistyped_revocation_url). Each key is decided on its own, so the valid key resolves "+
			"beside a bad one, and a body that is not a key set is a discovery failure, which the "+
			"resolver reports as document_unavailable.",
		directoryKeyReadCases(t), resolveFromDirectoryBody)
}
