package helpers

import (
	"strconv"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// buildRegSchemaMatchVectors pins the SEMANTICS of the admitted alphabet: for a fixed
// pattern and a fixed string, does the pattern accept it?
//
// Every case here is a pattern the alphabet admits — the point is not which schemas
// are refused but that two conformant validators agree about what an accepted one
// means. The verdict is derived by validating through the real face rather than by
// calling a regex directly, so the corpus records what a PAYLOAD experiences.
func buildRegSchemaMatchVectors(t *testing.T) []matchVector {
	t.Helper()
	cases := []struct {
		name    string
		pattern string
		value   string
		want    bool
	}{
		// The trailing-newline family. Python's "$" also matches just before a final
		// newline where RE2 and ECMA-262 match only at the very end, so every one of
		// these conformed in one port and violated in the other two.
		{"anchored_literal_exact", "^abc$", "abc", true},
		{"anchored_literal_trailing_newline", "^abc$", "abc\n", false},
		{"vat_pattern_exact", "^[A-Z]{2}[0-9]+$", "DE12345", true},
		{"vat_pattern_trailing_newline", "^[A-Z]{2}[0-9]+$", "DE12345\n", false},
		{"vat_pattern_embedded_newline", "^[A-Z]{2}[0-9]+$", "DE123\n45", false},
		{"vat_pattern_wrong_shape", "^[A-Z]{2}[0-9]+$", "not-a-vat", false},

		// The character-class family. \d, \w and \s are Unicode-aware in Python and
		// ASCII in the other two, so a non-ASCII digit or letter conformed in one port
		// alone.
		{"digits_ascii", `^\d+$`, "12345", true},
		{"digits_arabic_indic", `^\d+$`, "١٢٣", false},
		{"digits_fullwidth", `^\d+$`, "１２３", false},
		{"word_ascii", `^\w+$`, "abc_123", true},
		{"word_latin_supplement", `^\w+$`, "Ä", false},
		{"explicit_space_matches", `^a[ \t]b$`, "a b", true},
		{"explicit_space_refuses_nbsp", `^a[ \t]b$`, "a\u00a0b", false},
		// \xHH is the one escape admitted by shape rather than by letter, so its
		// meaning is pinned here as well as its acceptance.
		{"hex_escape_matches", `^\x41$`, "A", true},
		// The dot's line-terminator set. RE2 and Python exclude only "\n"; ECMA-262
		// excludes all four terminators, so "^.$" against a carriage return conformed in
		// two SDKs and violated in the third until the odd one out was corrected.
		{"dot_matches_a_carriage_return", `^.$`, "\r", true},
		{"dot_refuses_a_newline", `^.$`, "\n", false},
		{"dot_matches_an_ordinary_character", `^.$`, "a", true},
		{"hex_escape_refuses_another_letter", `^\x41$`, "B", false},

		// Ordinary matching, so the dimension is not only about the edge cases.
		{"class_range", "^[a-z0-9-]+$", "thistlecomb-gmbh", true},
		{"class_range_refuses_uppercase", "^[a-z0-9-]+$", "Thistlecomb", false},
		{"alternation_first", "^(cat|dog)$", "cat", true},
		{"alternation_second", "^(cat|dog)$", "dog", true},
		{"alternation_neither", "^(cat|dog)$", "fox", false},
		{"non_capturing_repeat", "^(?:ab)+$", "ababab", true},
		{"non_capturing_repeat_partial", "^(?:ab)+$", "aba", false},
		{"counted_repeat_exact", `^\d{5}$`, "12345", true},
		{"counted_repeat_too_few", `^\d{5}$`, "1234", false},
		{"unanchored_substring", "[0-9]+", "abc123def", true},
		{"empty_value_against_plus", "^[a-z]+$", "", false},
	}
	out := make([]matchVector, 0, len(cases))
	for _, c := range cases {
		schema := objectSchema(`{"type":"string","pattern":` + strconv.Quote(c.pattern) + `}`)
		sch, v := CompileRegistrationSchema([]byte(schema))
		if v != SchemaAccepted {
			t.Fatalf("match vector %s: its pattern is not admitted by the alphabet (%s)", c.name, v)
		}
		got := len(sch.Validate(map[string]any{"vat_id": c.value})) == 0
		if got != c.want {
			t.Fatalf("match vector %s: oracle matches=%v, intended=%v for pattern %q value %q",
				c.name, got, c.want, c.pattern, c.value)
		}
		out = append(
			out,
			matchVector{Name: c.name, Pattern: c.pattern, Value: c.value, Matches: got, Outcome: vectorio.Accepted},
		)
	}
	return out
}
