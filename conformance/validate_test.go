// Package conformance holds machine checks that the doc-conformance denylist
// gate structurally cannot perform: it actually *evaluates* the protovalidate
// CEL constraints embedded in the proto, and validates the example payloads in
// the docs against the wire contract. A green run here means the constraints
// fire as written and the documented examples would survive ingestion.
package conformance

import (
	"errors"
	"slices"
	"testing"

	protovalidate "buf.build/go/protovalidate"
)

// runValidationCases evaluates each case and, for an invalid one, asserts the
// expected rule id is among the violations it produced.
func runValidationCases(t *testing.T, cases []validationCase) {
	t.Helper()
	v, err := protovalidate.New()
	if err != nil {
		t.Fatalf("protovalidate.New: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { checkValidationCase(t, v, tc) })
	}
}

// checkValidationCase evaluates one case: a valid one passes, and an invalid one fails with
// the rule id it declares among its violations.
func checkValidationCase(t *testing.T, v protovalidate.Validator, tc validationCase) {
	t.Helper()
	err := v.Validate(tc.msg)
	if tc.wantValid {
		if tc.wantRule != "" {
			t.Fatalf("valid case must not declare a wantRule (got %q)", tc.wantRule)
		}
		if err != nil {
			t.Errorf("expected VALID, got error: %v", err)
		}
		return
	}
	if tc.wantRule == "" {
		t.Fatalf("invalid case must declare the rule id it expects to fire")
	}
	var verr *protovalidate.ValidationError
	if !errors.As(err, &verr) {
		t.Fatalf("expected INVALID (rule %q), but validation passed (err=%v)", tc.wantRule, err)
	}
	if !violationsContain(verr, tc.wantRule) {
		t.Errorf(
			"expected a violation of rule %q, got %v — the case is rejected for a different reason than intended.",
			tc.wantRule,
			violationIDs(verr),
		)
	}
}

func violationIDs(verr *protovalidate.ValidationError) []string {
	ids := make([]string, 0, len(verr.Violations))
	for _, v := range verr.Violations {
		ids = append(ids, v.Proto.GetRuleId())
	}
	return ids
}

func violationsContain(verr *protovalidate.ValidationError, id string) bool {
	for _, v := range verr.Violations {
		if v.Proto.GetRuleId() == id {
			return true
		}
	}
	return false
}

// TestProtovalidateConstraints exercises every CEL/standard constraint added by
// the licensing core against representative valid and invalid instances. Until
// this existed, a syntactically-valid-but-wrong CEL (mis-anchored regex,
// renamed field reference) shipped green because nothing in the toolchain ever
// evaluated the constraints — `buf lint` is style-only and `buf generate` just
// embeds the option bytes. This is the regression guard for that whole class.
func TestProtovalidateConstraints(t *testing.T) {
	runValidationCases(t, licensingCases())
}

// TestIdempotencyKeyRequired asserts the state-mutating requests require a
// non-empty idempotency_key — the dedup guarantee has no teeth without it. The
// proto declares the contract ahead of full enforcement; this is the guard that
// the required-key constraint actually fires across every SDK.
func TestIdempotencyKeyRequired(t *testing.T) {
	runValidationCases(t, idempotencyCases())
}

// TestErrorDetailConstraints exercises the unified error model: every per-domain
// detail's reason enum must be a defined, non-UNSPECIFIED value (defined_only +
// not_in:[0]), and the ErrorDetail wrapper validates the nested detail. This is
// the regression guard that errors are read as a typed proto reason — never an
// UNSPECIFIED placeholder or an out-of-range int — across every SDK language.
func TestErrorDetailConstraints(t *testing.T) {
	runValidationCases(t, errorDetailCases())
}

// standardRuleIDs are the buf-provided (non-custom-CEL) rule ids the corpus
// legitimately expects. Completeness (below) is enforced only over the custom
// CEL rules authored in this repo — the standard rules are buf's, not ours — but
// listing them lets the integrity check reject a mistyped wantRule that is
// neither a real custom CEL id nor a known standard rule.
var standardRuleIDs = map[string]bool{
	"string.pattern":     true,
	"required":           true,
	"repeated.max_items": true,
	"repeated.min_items": true,
	"int64.gte":          true,
	"int32.gte":          true,
	"int32.gte_lte":      true,
	"string.max_len":     true,
	"string.min_len":     true,
	"enum.not_in":        true,
	"enum.defined_only":  true,
}

// TestCELRuleCoverage is INV-5: every custom CEL rule id declared in the proto
// must be exercised by at least one invalid case that fails *because of that
// rule*, and every rule a case claims must be a real rule (no typos, no stale
// ids). Coverage is derived from the descriptor, not a hand-kept list, so a
// newly-added CEL is REQUIRED to have a triggering test the moment it exists —
// closing the gap where a rule could ship untested and green. It composes with
// runValidationCases: that proves each claimed rule actually fires; this proves
// every declared rule is claimed. Together: every declared CEL actually fires.
func TestCELRuleCoverage(t *testing.T) {
	declared := declaredCELIDs()
	if len(declared) == 0 {
		t.Fatal("no custom CEL ids found in the descriptor — the resolver path drifted; INV-5 would be vacuous.")
	}

	all := slices.Concat(licensingCases(), idempotencyCases(), errorDetailCases())

	claimed := map[string]bool{}
	for _, c := range all {
		if c.wantValid {
			continue
		}
		claimed[c.wantRule] = true
		// Integrity: a claimed rule must be a real rule — a declared custom CEL or a
		// known standard rule — so a typo cannot masquerade as coverage.
		if !declared[c.wantRule] && !standardRuleIDs[c.wantRule] {
			t.Errorf(
				"case %q claims rule %q, which is neither a declared custom CEL id nor a known standard rule (typo, or a new "+
					"standard rule to add to standardRuleIDs).",
				c.name,
				c.wantRule,
			)
		}
	}

	// Completeness: every declared custom CEL id must be claimed by some case.
	for id := range declared {
		if !claimed[id] {
			t.Errorf(
				"custom CEL rule %q is declared in the proto but no invalid case exercises it — add a case whose wantRule is %q.",
				id,
				id,
			)
		}
	}
}
