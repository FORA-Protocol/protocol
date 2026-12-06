package helpers_test

// The wire-names corpus: its path, its rows and the conversion its replay checks.

import (
	"strings"
	"unicode"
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
	// Ok is whether this decodes at all. When false, Bytes is empty.
	Ok bool `json:"ok"`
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
