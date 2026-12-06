package helpers

import (
	"slices"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

type entryCase struct {
	name  string
	entry *forav1.ResourceEntry
}

// publisherEntry is a valid catalog entry, changed by mutate when it is not nil.
func publisherEntry(mutate func(e *forav1.ResourceEntry)) *forav1.ResourceEntry {
	e := &forav1.ResourceEntry{
		Domain: "publisher.example", Path: "/premium/article-42.html",
		Terms: []*forav1.LicenseTerm{ltEnumerated(ltFreePricing(), nil)},
	}
	if mutate != nil {
		mutate(e)
	}
	return e
}

// buildLTEntryVectors emits the ValidateResourceEntry corpus: the composition of
// the two tiers in the Exchange's order, over the entry exactly as given.
func buildLTEntryVectors(t *testing.T) []ltEntryVector {
	t.Helper()
	cases := slices.Concat(
		shapeEntryCases(),
		restrictionEntryCases(),
		obligationEntryCases(),
		pricingAndLicenseEntryCases(),
		termRejectEntryCases(),
	)
	celIDs := CrossFieldRuleIDsForTest(t)
	out := make([]ltEntryVector, 0, len(cases))
	for _, c := range cases {
		out = append(out, ltEmitEntry(t, celIDs, c, ltProtoJSON))
	}
	// The same entries again in the spelling an Exchange actually serves. A
	// generated schema cannot express "a null is how proto-JSON writes an absent
	// field", so that rule lives in each port's wire-policy seam — and a port
	// that parses around the seam refuses a body the oracle and the other port
	// both accept. Nothing caught that before these, because every other case is
	// written in the compact spelling, where the null never appears.
	for _, c := range wireFormEntryCases() {
		out = append(out, ltEmitEntry(t, celIDs, c, ltWireJSON))
	}
	return out
}

// shapeEntryCases cover accepted entries, their warnings and the structural rules.
func shapeEntryCases() []entryCase {
	return []entryCase{
		{"valid_minimal", publisherEntry(nil)},
		{
			"domain_with_port_and_single_label_accepted",
			publisherEntry(func(e *forav1.ResourceEntry) { e.Domain = "edge:8787" }),
		},
		{"alias_resolved_before_membership_no_warning", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindFunction, []string{"Generative-AI"}, nil),
			}
		})},
		// Folding must not invent a collision, recorded here rather than in the
		// per-term list because only the composed face answers what an Exchange
		// answers. A bare alias earns an unregistered-token warning when it is read
		// AS WRITTEN, and earns none once the fold resolves it to a registered token;
		// the entry face folds a copy first, exactly as the Exchange does, so the
		// warning this records is the one a publisher is really sent. Its neighbour
		// above pins the same asymmetry for membership; this one pins it for
		// disjointness.
		{"alias_disjoint_after_fold_accepted", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindFunction, []string{"scrape"}, []string{"ai-train"}),
			}
		})},
		{"unknown_token_warns_with_entry_path", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms = append(e.Terms, ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
				x.Restrictions = []*forav1.Restriction{
					ltRestriction(ltKindFunction, []string{"ai-train", "flibbertigibbet"}, nil),
				}
			}))
		})},
		{
			"structural_path_without_slash",
			publisherEntry(func(e *forav1.ResourceEntry) { e.Path = "premium/article-42.html" }),
		},
		{"structural_empty_domain", publisherEntry(func(e *forav1.ResourceEntry) { e.Domain = "" })},
		{
			"structural_domain_with_scheme",
			publisherEntry(func(e *forav1.ResourceEntry) { e.Domain = "https://publisher.example" }),
		},
		{"structural_padded_token_fails_wire_before_fold", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Restrictions = []*forav1.Restriction{ltRestriction(ltKindGeography, []string{" de "}, nil)}
		})},
		{"structural_nested_cel_only", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms = append(
				e.Terms,
				ltEnumerated(
					&forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_PER_UNIT, Rate: "0.05", Currency: "USD"},
					nil,
				),
			)
		})},
	}
}

// restrictionEntryCases hold one case per cross-field rule of a term and its
// restrictions.
func restrictionEntryCases() []entryCase {
	return []entryCase{
		// One case per cross-field rule reachable from an entry. Before these, the
		// only nested-CEL case was a Pricing one, so the three sites a port walks to
		// reach Restriction, Obligation and a nested License were never isolated —
		// deleting those walk sites from a port left every test green. Each case
		// carries exactly ONE cross-field violation: Go reports them in descriptor
		// order and the ports in walk order, so a case with two would be order-flaky
		// across languages. Each also stays far under the list bounds, or the
		// cardinality rule would fire too and be classified as field-level, masking
		// the rule the case exists to isolate.
		// A catalog term carries its price. The rule is the entry's, not the
		// term's, because an offer's term carries none (its price is
		// Offer.pricing), so a port checks it on the entry it walks.
		{"cross_field_resource_entry_term_without_pricing", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Pricing = nil
		})},
		{"cross_field_restriction_permitted_prohibited_overlap", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindFunction, []string{"ai-train"}, []string{"ai-train"}),
			}
		})},
		{"cross_field_license_term_one_restriction_per_kind", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindFunction, []string{"ai-train"}, nil),
				ltRestriction(ltKindFunction, []string{"crawl"}, nil),
			}
		})},
		// The twin of the case above, one past the restrictions cap. The one-per-kind
		// rule carries a size test so a list longer than the cap reports the cap and
		// nothing else, and all three languages must agree on that silence: the ports
		// evaluate this rule themselves, so without a vector here a port that kept
		// reporting it would diverge from the wire with every suite green. Duplicate
		// kinds throughout, so the rule WOULD fire were the list short enough.
		{"structural_over_cap_restrictions_silences_one_per_kind", publisherEntry(func(e *forav1.ResourceEntry) {
			for i := 0; i < 9; i++ {
				e.Terms[0].Restrictions = append(e.Terms[0].Restrictions,
					ltRestriction(ltKindFunction, []string{"ai-train"}, nil))
			}
		})},
		{"cross_field_license_term_reference_only_requires_uri", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Semantics = forav1.TermSemantics_TERM_SEMANTICS_REFERENCE_ONLY
		})},
	}
}

// obligationEntryCases hold the cross-field rules of obligations.
func obligationEntryCases() []entryCase {
	return []entryCase{
		{"cross_field_obligation_share_alike_requires_scope_license", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Obligations = []*forav1.Obligation{{
				Kind:    forav1.ObligationKind_OBLIGATION_KIND_SHARE_ALIKE,
				Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
			}}
		})},
		{"cross_field_obligation_reporting_requires_reporting_kind", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Obligations = []*forav1.Obligation{{
				Kind:      forav1.ObligationKind_OBLIGATION_KIND_ATTRIBUTION,
				Trigger:   forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				Reporting: &forav1.ReportingObligation{},
			}}
		})},
		{"cross_field_obligation_reporting_no_endpoint", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Obligations = []*forav1.Obligation{{
				Kind:      forav1.ObligationKind_OBLIGATION_KIND_REPORTING,
				Trigger:   forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				Reporting: &forav1.ReportingObligation{Endpoint: proto.String("https://publisher.example/report")},
			}}
		})},
		{"cross_field_license_term_reporting_metering_none", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Pricing = &forav1.Pricing{
				Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "0",
				Metering: forav1.PricingMetering_PRICING_METERING_NONE.Enum(),
			}
			e.Terms[0].Obligations = []*forav1.Obligation{{
				Kind:    forav1.ObligationKind_OBLIGATION_KIND_REPORTING,
				Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
			}}
		})},
		// A REPORTING obligation with a window under the default metering is valid.
		{"reporting_obligation_with_window_accepted", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Obligations = []*forav1.Obligation{{
				Kind:    forav1.ObligationKind_OBLIGATION_KIND_REPORTING,
				Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				Reporting: &forav1.ReportingObligation{
					Window:         durationpb.New(30 * 24 * time.Hour),
					RequiredFields: []string{"consumed_quantity"},
				},
			}}
		})},
	}
}

// pricingAndLicenseEntryCases hold the cross-field rules of pricing and licenses.
func pricingAndLicenseEntryCases() []entryCase {
	return []entryCase{
		{"cross_field_pricing_free_zero_rate", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Pricing = &forav1.Pricing{
				Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "0.05", Currency: "USD",
			}
		})},
		// A pushed PER_UNIT term needs no estimate: the estimate is optional on
		// the term and on the offer.
		{"metered_term_with_no_estimate_accepted", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Pricing = &forav1.Pricing{
				Model: forav1.PricingModel_PRICING_MODEL_PER_UNIT, Rate: "0.00002", Currency: "USD",
				Unit: proto.String("tokens"),
			}
		})},
		{"cross_field_license_digest_required_with_uri", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].License = &forav1.License{
				Id:  proto.String("CC-BY-4.0"),
				Uri: proto.String("https://publisher.example/licence"),
			}
		})},
		// The same License rule reached through the OTHER path a port must walk —
		// an obligation's scope_license. A walk that reaches terms[].license but not
		// terms[].obligations[].scope_license passes the case above and fails here.
		{"cross_field_license_digest_required_via_scope_license", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Obligations = []*forav1.Obligation{
				{
					Kind:    forav1.ObligationKind_OBLIGATION_KIND_SHARE_ALIKE,
					Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
					ScopeLicense: &forav1.License{
						Id:  proto.String("CC-BY-SA-4.0"),
						Uri: proto.String("https://publisher.example/sa"),
					},
				},
			}
		})},
	}
}

// termRejectEntryCases are the entries the ingest tier refuses.
func termRejectEntryCases() []entryCase {
	return []entryCase{
		{"structural_too_many_terms", publisherEntry(func(e *forav1.ResourceEntry) {
			for len(e.Terms) < 33 {
				e.Terms = append(e.Terms, ltEnumerated(ltFreePricing(), nil))
			}
		})},
		{"term_reject_pricing_unit", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0] = ltEnumerated(ltPerUnitPricing("frobnications"), nil)
		})},
		{"term_reject_second_term_quota", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms = append(e.Terms, ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
				x.Quotas = []*forav1.Quota{{Metric: "gizmos", Limit: 1, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY}}
			}))
		})},
		{"term_reject_drops_that_terms_warnings", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0] = ltEnumerated(ltPerUnitPricing("frobnications"), func(x *forav1.LicenseTerm) {
				x.Restrictions = []*forav1.Restriction{ltRestriction(ltKindFunction, []string{"flibbertigibbet"}, nil)}
			})
			e.Terms = append(e.Terms, ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
				x.Obligations = []*forav1.Obligation{
					{
						Kind:    forav1.ObligationKind_OBLIGATION_KIND_OTHER,
						Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
					},
				}
			}))
		})},
		{"structural_and_term_reject_both_reported", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Path = "x"
			e.Terms[0] = ltEnumerated(ltPerUnitPricing("frobnications"), nil)
		})},
		// The ingest tier catching what the wire tier cleared. The entry is
		// wire-conformant — two different strings — so the boundary rule reports
		// nothing and the reject arrives with an entry-relative path.
		{"term_reject_restriction_canonical_disjoint", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0] = ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
				x.Restrictions = []*forav1.Restriction{
					ltRestriction(ltKindFunction, []string{"scrape"}, []string{"crawl"}),
				}
			})
		})},
		{"no_terms_accepted", publisherEntry(func(e *forav1.ResourceEntry) { e.Terms = nil })},
	}
}

// wireFormEntryCases are the entries spelled as an Exchange serves them.
func wireFormEntryCases() []entryCase {
	return []entryCase{
		{"wire_form_minimal_entry", publisherEntry(nil)},
		{"wire_form_entry_with_restrictions_and_obligations", publisherEntry(func(e *forav1.ResourceEntry) {
			e.Terms[0].Restrictions = []*forav1.Restriction{ltRestriction(ltKindFunction, []string{"ai-train"}, nil)}
			e.Terms[0].Obligations = []*forav1.Obligation{{
				Kind:    forav1.ObligationKind_OBLIGATION_KIND_ATTRIBUTION,
				Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
			}}
		})},
	}
}

// ltEmitEntry records what ValidateResourceEntry answers for c's entry. render is how
// the entry is spelled into the corpus. The verdict is taken from the MESSAGE either
// way, so the spelling is the only variable.
func ltEmitEntry(t *testing.T, celIDs map[string]bool, c entryCase, render ltRender) ltEntryVector {
	t.Helper()
	before := render(t, c.entry)
	verdict := ValidateResourceEntry(c.entry) // REAL face
	if after := render(t, c.entry); string(after) != string(before) {
		t.Fatalf("%s: ValidateResourceEntry modified its input", c.name)
	}
	v := ltEntryVector{
		Name: c.name, Entry: before, Outcome: vectorio.Outcome(verdict.Reason()),
		CrossFieldRules: []string{}, TermRules: []ltFinding{}, Warnings: ltWarningsOf(verdict.Warnings),
	}
	for _, viol := range verdict.Violations {
		switch {
		case ltIngestRejectRuleIDs[viol.Rule]:
			v.TermRules = append(v.TermRules, ltFindingOf(viol.Rule, viol.Path, viol.Token, viol.Message))
		case celIDs[viol.Rule]:
			v.CrossFieldRules = append(v.CrossFieldRules, viol.Rule)
		default:
			v.StructuralViolation = true
		}
	}
	return v
}
