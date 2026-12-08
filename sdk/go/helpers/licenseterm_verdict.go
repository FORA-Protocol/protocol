package helpers

// The verdicts of the license-term and resource-entry checks, and the reason token a refusal
// of either reports.

import (
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// RuleViolation is one reason an entry or a term would be refused. Rule is the
// rule id (an ingest-tier id such as RulePricingUnitRegistered, or the protovalidate rule id of a wire-tier
// violation); Path is the snake_case proto-JSON field path relative to the
// message that was checked, e.g. "terms[2].pricing.unit"; Token is the
// offending value when the rule is about one token, else empty; Message is the
// human-readable reason.
//
// Message is identical across the three SDKs for an INGEST-tier violation, which
// is SDK-owned code in each and whose strings are what an Exchange puts in
// warnings[]. It is not, and cannot be, for a wire-tier one: there the reason
// comes from each language's own validator — protovalidate, Zod, Pydantic — three
// engines with three vocabularies. That is why the shared corpus records a
// wire-tier violation as a boolean and an ingest-tier one as a whole finding.
type RuleViolation struct {
	Rule    string
	Path    string
	Token   string
	Message string
}

// Error implements error so ValidateLicenseTerm can return a violation as its
// error while callers still branch on the typed fields via errors.As.
func (v *RuleViolation) Error() string { return v.Message }

// RuleWarning is one non-fatal finding. Its Message is the exact string the
// Exchange puts in PushResourcesResponse.warnings for the same finding.
type RuleWarning struct {
	Rule    string
	Path    string
	Token   string
	Message string
}

// EntryVerdict is what ValidateResourceEntry reports: every reason the entry
// would be refused, wire tier first, then the ingest tier per term, followed by
// the warnings the accepted terms would carry.
type EntryVerdict struct {
	Violations []RuleViolation
	Warnings   []RuleWarning
}

// OK reports whether the entry carries no violation. Warnings do not fail it.
func (v EntryVerdict) OK() bool { return len(v.Violations) == 0 }

// Reason is the reason token of the verdict: "rule_violation" when the entry carries a
// violation, and "" when it carries none.
func (v EntryVerdict) Reason() string {
	if v.OK() {
		return ""
	}
	return reasonRuleViolation
}

// ValidateLicenseTerm runs the ingest-tier checks over one term. It returns a
// *RuleViolation as the error for a hard reject, in a fixed order: a bare
// Pricing.unit that is not a registered token, then the first offending quota
// metric, then the first restriction whose permitted and prohibited lists name
// one token once canonicalised. When the term is accepted it returns the
// warnings it would carry: one per unregistered bare restriction token, in
// restriction order with permitted before prohibited, then one per
// OBLIGATION_KIND_OTHER obligation without detail. Empty and vendor-namespaced
// (containing ":") tokens are never membership-checked.
//
// Every check but one reads the term as ALREADY CANONICAL, which is what
// NormalizeLicenseTerm produces. The exception is the disjointness check, which
// folds what it compares: it exists because a rule that compares spellings
// answers a question about tokens, so a rule written to close that gap must not
// in turn assume its own caller folded first.
//
// The wire tier is not re-run here: token format, PER_UNIT⇒unit, FREE⇒rate 0,
// one restriction per kind and the presence rules are protovalidate's, and
// ValidateResourceEntry composes the two tiers. Disjointness is the one property
// BOTH tiers assert, over different values — permitted∩prohibited over the tokens
// as written, and the rule below over the tokens the fold produces — so a term
// the first clears can still fail the second, and a term that fails both is
// reported by both.
func ValidateLicenseTerm(term *forav1.LicenseTerm) ([]RuleWarning, error) {
	warnings, err := validateLicenseTerm(term)
	if err != nil {
		return nil, &RefusalError{Reason: reasonRuleViolation, Err: err}
	}
	return warnings, nil
}

// reasonRuleViolation is the reason token of a license term or resource entry that a rule
// refuses (see RefusalReason and EntryVerdict.Reason).
const reasonRuleViolation = "rule_violation"
