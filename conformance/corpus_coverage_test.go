// Package conformance — corpus_coverage_test.go is a coverage guard over the
// GENERATED validation corpus (conformance/corpus/cases.json). It does NOT
// re-validate cases (that is corpus_test.go's job); it asserts the corpus
// EXERCISES specific field-level rule classes that the parity harness must cover.
//
// These five classes were the blind spots that let money/validation bugs ship
// green: money's divergent value space, the empty-money
// positive ” accept, repeated-item length bounds, pattern-derived
// required-presence, and presence-tracked-enum omitted-is-valid. Each is
// asserted over the corpus JSON — the behavioral
// artifact the clients consume — not over corpusgen source. When corpusgen is
// updated to emit these mutants, each assertion flips to green.
package conformance

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// moneyJSONKeys are the proto-JSON (snake_case) field names of every money-typed
// string field in the schema: Cost.amount/unit_cost, Pricing.rate/unit_cost,
// RequestConstraints.max_unit_cost. Money carries a value space (negatives, NaN,
// Infinity, scientific notation, and the accepted-empty edge) distinct from the
// generic token/hash patterns, so its coverage must be checked on these keys.
var moneyJSONKeys = map[string]bool{
	"amount":        true,
	"unit_cost":     true,
	"rate":          true,
	"max_unit_cost": true,
}

// moneyKillers are values that fail ONLY the money pattern ^([0-9]+([.][0-9]+)?)?$
// (they MATCH the token/hash patterns, so they are money-selective). A parity
// corpus that never feeds these to a money field cannot prove the clients reject
// what Go rejects for money specifically.
var moneyKillers = map[string]bool{
	"-5":       true,
	"NaN":      true,
	"Infinity": true,
	"1E3":      true,
}

// moneyFieldValues walks a decoded proto-JSON value and returns every string
// value found under a money-typed key, at any nesting depth.
func moneyFieldValues(v any) []string {
	var out []string
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				if s, ok := val.(string); ok && moneyJSONKeys[k] {
					out = append(out, s)
				}
				walk(val)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return out
}

// containsArrayOfStrings reports whether the decoded JSON has any array holding a
// string element (i.e. a repeated string field is materialized) at any depth.
func containsArrayOfStrings(v any) bool {
	found := false
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			for _, val := range t {
				walk(val)
			}
		case []any:
			for _, e := range t {
				if _, ok := e.(string); ok {
					found = true
				}
				walk(e)
			}
		}
	}
	walk(v)
	return found
}

func decodeCaseJSON(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode case json: %v", err)
	}
	return v
}

func ruleMatches(rules []string, substr string) bool {
	for _, r := range rules {
		if strings.Contains(r, substr) {
			return true
		}
	}
	return false
}

// coverageClass is one rule class the corpus must exercise: exercises reports whether a case
// does, and missing names the class when none does.
type coverageClass struct {
	name      string
	exercises func(t *testing.T, c corpusCase) bool
	missing   string
}

// coverageClasses are the five field-level rule classes the corpus has to exercise.
var coverageClasses = []coverageClass{
	{
		// Class 1 — money-specific killer values must be exercised as INVALID.
		name: "invalid_money_killer_values",
		exercises: func(t *testing.T, c corpusCase) bool {
			return !c.Valid && slices.ContainsFunc(moneyFieldValues(decodeCaseJSON(t, c.JSON)),
				func(val string) bool { return moneyKillers[val] })
		},
		missing: "MISSING CLASS 1 (money killers): no INVALID case feeds a money field " +
			"(amount/unit_cost/rate/max_unit_cost) one of -5/NaN/Infinity/1E3; the corpus " +
			"proves the clients reject 'two words' but never the money-specific value space",
	},
	{
		// Class 2 — the positive empty-money blind spot: '' must be VALID on a money field.
		name: "valid_empty_money_value",
		exercises: func(t *testing.T, c corpusCase) bool {
			return c.Valid && slices.Contains(moneyFieldValues(decodeCaseJSON(t, c.JSON)), "")
		},
		missing: "MISSING CLASS 2 (positive empty money): no VALID case has a money field " +
			"equal to \"\"; the empty-money blind spot (clients wrongly rejecting accepted-empty money) " +
			"is unguarded — baselines use \"0\", never \"\"",
	},
	{
		// Class 3 — repeated string items length bounds (min_len/max_len).
		name: "invalid_repeated_item_length",
		exercises: func(t *testing.T, c corpusCase) bool {
			return !c.Valid && (ruleMatches(c.Rules, "min_len") || ruleMatches(c.Rules, "max_len")) &&
				containsArrayOfStrings(decodeCaseJSON(t, c.JSON))
		},
		missing: "MISSING CLASS 3 (repeated item length): no INVALID case pairs a " +
			"string.min_len/max_len rule with an array-of-strings value; repeated.items " +
			"min_len=1/max_len=64 (values/permitted/prohibited) are enforced in clients but " +
			"never exercised as too_short/too_long list mutants",
	},
	{
		// Class 4 — pattern-derived required-presence: Quota.metric omitted must be
		// INVALID (its pattern rejects '', so omission is a violation) — beyond the
		// single explicit `required` field the current 'missing' edge covers.
		name: "invalid_pattern_required_presence",
		exercises: func(t *testing.T, c corpusCase) bool {
			return c.Message == "Quota" && !c.Valid && omits(t, c, "metric") &&
				ruleMatches(c.Rules, "string.pattern")
		},
		missing: "MISSING CLASS 4 (pattern-derived required presence): no INVALID Quota case " +
			"OMITS 'metric' and trips string.pattern; the 'missing' edge fires only for the one " +
			"explicit required field, so pattern-required presence (Quota.metric) is untested",
	},
	{
		// Class 5 — presence-tracked-enum omitted-is-valid: a proto3 optional enum
		// that rejects its zero (not_in:[0]) must still ACCEPT omission. This is the
		// property the optional-field design rests on — a publisher that omits the
		// hint is the common case — and it lives on ResourceEntry.resource_mutability.
		// If a regenerated client drops the optional keyword, omitted feeds start
		// being rejected while every other gate stays green; this class fails loudly.
		name: "valid_presence_tracked_enum_omitted",
		exercises: func(t *testing.T, c corpusCase) bool {
			return c.Message == "ResourceEntry" && c.Valid && omits(t, c, "resource_mutability")
		},
		missing: "MISSING CLASS 5 (presence-tracked enum, omitted-is-valid): no VALID ResourceEntry " +
			"case OMITS 'resource_mutability'; the property that an optional not_in:[0] enum accepts " +
			"omission (the common ingest case) is unguarded, so dropping the 'optional' keyword would " +
			"reject every omitting feed with all gates green",
	},
}

// omits reports whether the case's JSON is an object without the member.
func omits(t *testing.T, c corpusCase, member string) bool {
	t.Helper()
	obj, ok := decodeCaseJSON(t, c.JSON).(map[string]any)
	if !ok {
		return false
	}
	_, present := obj[member]
	return !present
}

// TestCorpusCoverage guards that the generated corpus exercises the five
// field-level rule classes that were identified as missing. Each subtest is an
// independent coverage assertion whose failure names exactly which mutant class
// the corpus lacks. It fails NOW (corpus has 86 cases, none of these classes) and
// passes once corpusgen emits them.
func TestCorpusCoverage(t *testing.T) {
	cases := loadCorpus(t)
	for _, class := range coverageClasses {
		t.Run(class.name, func(t *testing.T) {
			for _, c := range cases {
				if class.exercises(t, c) {
					return
				}
			}
			t.Errorf("%s (%d cases scanned)", class.missing, len(cases))
		})
	}
}
