package helpers_test

// The wire-names corpus: its path, its rows and the conversion its replay checks.

import (
	"crypto/ed25519"
	"strings"
	"unicode"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

const wireNamesVectorsPath = "testdata/wire-names-vectors.json"

type snakeCase struct {
	Name string `json:"name"`
	// JSONName is protojson's spelling, or a value chosen to separate the three rules.
	JSONName string `json:"json_name"`
	// Snake is what every language must recover from it.
	Snake string `json:"snake"`
	// Outcome is always "accepted": the operation refuses no row of this list.
	Outcome string `json:"outcome"`
}

type hexCase struct {
	Name string `json:"name"`
	Hex  string `json:"hex"`
	// Outcome is "refused:bad_signature_hex" when VerifyOffer refuses the value as no hex
	// signature, and "accepted" when it decodes (the verification then fails on the
	// signature itself, which this row does not judge). When refused, Bytes is empty.
	Outcome string `json:"outcome"`
	// Bytes is the decoding, lowercase hex of the result — trivially itself for a valid
	// input, and present so a replay compares the VALUE rather than only the verdict.
	Bytes string `json:"bytes"`
}

// snakeFromJSONName is the rule, stated once here and replayed everywhere.
func snakeFromJSONName(jsonName string) string {
	var b strings.Builder
	for _, r := range jsonName {
		// ASCII A-Z only. A Unicode uppercase predicate answers differently for characters
		// protojson never emits, which is how the three copies drifted.
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('_')
			b.WriteRune(unicode.ToLower(r))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// verifyOfferHex runs VerifyOffer on an empty offer with value as its signature, under an
// all-zero key: it refuses the value as no hex signature, or decodes it and fails the
// signature itself.
func hexOutcome(value string) string {
	switch reason := helpers.RefusalReason(verifyOfferHex(value)); reason {
	case "offer_signature_invalid":
		return vectorio.Accepted // decoded; the signature itself failed, which this row does not judge
	default:
		return vectorio.Outcome(reason)
	}
}

func verifyOfferHex(value string) error {
	return helpers.VerifyOffer(&forav1.Offer{}, value, make(ed25519.PublicKey, ed25519.PublicKeySize))
}
