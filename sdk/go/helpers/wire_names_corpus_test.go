package helpers_test

// Go replay of the wire-name and hex corpus (wire-names-vectors.json).
//
// Go replays it too rather than only emitting it — a corpus its own oracle does not
// consume proves nothing about the oracle. The hex half is checked against the STDLIB
// decoder rather than against the emitter's own call, so the vectors record what Go's
// hex.DecodeString actually does and the other two languages are held to that.

import (
	"encoding/hex"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func TestWireNamesCorpusReplay(t *testing.T) {
	var doc struct {
		Snake []snakeCase `json:"snake_from_json_name"`
		Hex   []hexCase   `json:"hex_decode"`
	}
	if err := vectorio.Load(wireNamesVectorsPath, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Snake) == 0 || len(doc.Hex) == 0 {
		t.Fatalf("%s carries %d name and %d hex vectors — the replay would assert nothing",
			wireNamesVectorsPath, len(doc.Snake), len(doc.Hex))
	}

	replaySnakeNames(t, doc.Snake)
	replayHexDecoding(t, doc.Hex)
}

func replaySnakeNames(t *testing.T, cases []snakeCase) {
	t.Helper()
	for _, v := range cases {
		t.Run("snake/"+v.Name, func(t *testing.T) {
			if got := snakeFromJSONName(v.JSONName); got != v.Snake {
				t.Errorf("snakeFromJSONName(%q) = %q, want %q", v.JSONName, got, v.Snake)
			}
		})
	}
}

func replayHexDecoding(t *testing.T, cases []hexCase) {
	t.Helper()
	var refused int
	for _, v := range cases {
		t.Run("hex/"+v.Name, func(t *testing.T) {
			decoded, err := hex.DecodeString(v.Hex)
			got := vectorio.Outcome(helpers.RefusalReason(verifyOfferHex(v.Hex)))
			if got != v.Outcome || (err == nil) != (v.Outcome == vectorio.Accepted) {
				t.Fatalf("VerifyOffer(%q) outcome = %s (decoder err %v), want %s", v.Hex, got, err, v.Outcome)
			}
			if err == nil && hex.EncodeToString(decoded) != v.Bytes {
				t.Errorf("hex.DecodeString(%q) = %x, want %s", v.Hex, decoded, v.Bytes)
			}
		})
		if v.Outcome != vectorio.Accepted {
			refused++
		}
	}
	// Both verdicts present, or the corpus asserts only half a rule.
	if refused == 0 || refused == len(cases) {
		t.Errorf("hex corpus refuses %d of %d — both outcomes are needed", refused, len(cases))
	}
}
