package resolvers_test

// Golden-vector emitter for the wellknown-key-set corpus.
//
// A WellKnownKeyResolver reads one JWK Set from a fixed URL and decides each key in it on
// its own: a key the SDK's one JWK decoder refuses is skipped, and the set's other keys
// still resolve. Each row serves one set with one fault in one of its keys: a key that
// encodes a point of low order beside a valid key, a key whose x is one byte short
// beside a valid key, and a set whose only key is of low order, which resolves to no key
// as an empty set does. One more row has no fault: a valid key whose kty and crv are
// written in mixed letter case, which the decoder matches in any case, as the directory
// readers do. The last row's fault is in the set: its keys member is a key, not an array,
// so the set is not a key set, and the read is refused as document_unavailable, as every
// key set read refuses it (decodeKeySet).
//
// Go is the oracle: the emitter drives the real resolver against a peer that serves the
// set, and fails when what it did differs from the intent below. `go test` asserts the
// committed file matches a fresh emit; a mismatch leaves a .got file beside the corpus
// (vectorio.Check).

import (
	"encoding/json"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func wellKnownKeySetCases(t *testing.T) []wellKnownKeySetVector {
	valid := harness.Key(t, "wellknown-key-set").Public
	lowOrder := ed25519Member("low-order.v1", harness.LowOrderKey())
	validMember := ed25519Member("valid.v1", valid)
	mixedCase := ed25519Member("mixed-case.v1", valid)
	mixedCase.Kty, mixedCase.Crv = "oKp", "ed25519"
	return []wellKnownKeySetVector{
		{
			Name: "low_order_beside_valid", Keys: keysMember(lowOrder, validMember),
			Kid: validMember.GetKid(), Resolved: validMember.X, Outcome: vectorio.Accepted,
		},
		{
			Name: "wrong_length_beside_valid",
			Keys: keysMember(ed25519Member("short.v1", valid[1:]), validMember),
			Kid:  validMember.GetKid(), Resolved: validMember.X, Outcome: vectorio.Accepted,
		},
		{
			Name: "low_order_only", Keys: keysMember(lowOrder),
			Kid: lowOrder.GetKid(), Resolved: "", Outcome: vectorio.Accepted,
		},
		{
			Name: "mixed_case_type", Keys: keysMember(mixedCase),
			Kid: mixedCase.GetKid(), Resolved: mixedCase.X, Outcome: vectorio.Accepted,
		},
		{
			Name: "keys_not_array", Keys: harness.ProtoJSON(validMember),
			Kid: validMember.GetKid(), Resolved: "", Outcome: vectorio.Outcome("document_unavailable"),
		},
	}
}

// keysMember is the keys member of a JWK Set that lists keys, each rendered as the
// protocol renders a JsonWebKey.
func keysMember(keys ...*forav1.JsonWebKey) json.RawMessage {
	var set struct {
		Keys json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(harness.ProtoJSON(&forav1.WBAFile{Keys: keys}), &set); err != nil {
		panic("render the keys member: " + err.Error())
	}
	return set.Keys
}

// TestPeerGenerateWellKnownKeySetVectors emits the wellknown-key-set golden corpus.
func TestPeerGenerateWellKnownKeySetVectors(t *testing.T) {
	t.Parallel()
	emitFaceRows(t, "wellknown-key-set-vectors.json",
		"Which key a WellKnownKeyResolver hands out for kid when the JWK Set at its URL lists keys, "+
			"one of which has a fault: a key that encodes a point of low order beside a valid key "+
			"(low_order_beside_valid); a key whose x is 31 bytes beside a valid key "+
			"(wrong_length_beside_valid); or a low-order key alone (low_order_only). Each key is "+
			"decided on its own, so the valid key resolves, and a set with no usable key under kid "+
			"resolves to no key (resolved empty), as an empty set does. A valid key whose kty and crv "+
			"are written in mixed letter case resolves (mixed_case_type): they match in any case. A set "+
			"whose keys member is the valid key itself rather than an array is not a key set "+
			"(keys_not_array): the read is refused as document_unavailable and resolves nothing.",
		wellKnownKeySetCases(t), resolveFromKeySet)
}
