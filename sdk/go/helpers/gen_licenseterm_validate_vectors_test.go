package helpers

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/vocab/functiontokens"
	"github.com/FORA-Protocol/protocol/gen/go/vocab/geographytokens"
	"github.com/FORA-Protocol/protocol/gen/go/vocab/usertypes"
	"google.golang.org/protobuf/proto"
)

type validateCase struct {
	name string
	term *forav1.LicenseTerm
}

func licenseURI() *forav1.License {
	return &forav1.License{
		Uri:       proto.String("https://example.com/license.txt"),
		UriDigest: proto.String("sha256:" + ltRepeatHex(64)),
	}
}

// buildLTValidateVectors emits the ValidateLicenseTerm corpus over canonical terms.
func buildLTValidateVectors(t *testing.T) []ltValidateVector {
	t.Helper()
	cases := slices.Concat(
		referenceAndUnitValidateCases(),
		quotaValidateCases(),
		restrictionWarningValidateCases(),
		obligationValidateCases(),
		disjointValidateCases(),
		scanOrderValidateCases(),
	)

	cases = append(cases, aliasValidateCases()...)

	out := make([]ltValidateVector, 0, len(cases))
	for _, c := range cases {
		warnings, err := ValidateLicenseTerm(c.term) // REAL face
		v := ltValidateVector{
			Name: c.name, Term: ltProtoJSON(t, c.term), Warnings: ltWarningsOf(warnings),
			Outcome: corpusOutcome(t, "licenseterm.validate#"+c.name, err),
		}
		if err != nil {
			var rv *RuleViolation
			if !errors.As(err, &rv) {
				t.Fatalf("%s: ValidateLicenseTerm returned a non-RuleViolation error: %v", c.name, err)
			}
			f := ltFindingOf(rv.Rule, rv.Path, rv.Token, rv.Message)
			v.Finding = &f
		}
		out = append(out, v)
	}
	return out
}

// referenceAndUnitValidateCases cover reference-only terms and the pricing unit.
func referenceAndUnitValidateCases() []validateCase {
	return []validateCase{
		{"reference_only_with_restrictions_accepted", &forav1.LicenseTerm{
			Semantics:    forav1.TermSemantics_TERM_SEMANTICS_REFERENCE_ONLY,
			License:      licenseURI(),
			Pricing:      ltPerUnitPricing("accesses"),
			Restrictions: []*forav1.Restriction{ltRestriction(ltKindFunction, []string{"ai-train"}, nil)},
		}},
		{"reference_only_bare_accepted", &forav1.LicenseTerm{
			Semantics: forav1.TermSemantics_TERM_SEMANTICS_REFERENCE_ONLY,
			License:   licenseURI(),
			Pricing:   ltPerUnitPricing("accesses"),
		}},
		{"pricing_unit_unregistered_rejected", ltEnumerated(ltPerUnitPricing("frobnications"), nil)},
		{"pricing_unit_registered_accepted", ltEnumerated(ltPerUnitPricing("tokens"), nil)},
		{"pricing_unit_namespaced_accepted", ltEnumerated(ltPerUnitPricing("thistlecomb:widgets"), nil)},
		{"pricing_unit_empty_not_checked", ltEnumerated(ltFreePricing(), nil)},
		{"pricing_unit_uppercase_rejected", ltEnumerated(ltPerUnitPricing("TOKENS"), nil)},
	}
}

// quotaValidateCases cover the quota metric and its place in the check order.
func quotaValidateCases() []validateCase {
	return []validateCase{
		{"quota_metric_unregistered_rejected", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Quotas = []*forav1.Quota{
				{Metric: "frobnications", Limit: 10, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY},
			}
		})},
		{"quota_metric_second_quota_rejected", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Quotas = []*forav1.Quota{
				{Metric: "tokens", Limit: 10, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY},
				{Metric: "frobnications", Limit: 10, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY},
			}
		})},
		{"quota_metric_registered_accepted", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Quotas = []*forav1.Quota{{Metric: "tokens", Limit: 10, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY}}
		})},
		{"quota_metric_namespaced_accepted", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Quotas = []*forav1.Quota{
				{Metric: "thistlecomb:widgets", Limit: 10, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY},
			}
		})},
		{
			"pricing_unit_checked_before_quota",
			ltEnumerated(ltPerUnitPricing("frobnications"), func(x *forav1.LicenseTerm) {
				x.Quotas = []*forav1.Quota{{Metric: "gizmos", Limit: 10, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY}}
				x.Restrictions = []*forav1.Restriction{ltRestriction(ltKindFunction, []string{"flibbertigibbet"}, nil)}
			}),
		},
	}
}

// restrictionWarningValidateCases cover the advisory token warnings.
func restrictionWarningValidateCases() []validateCase {
	return []validateCase{
		{"distinct_kinds_disjoint_tokens_accepted", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindFunction, []string{"ai-train"}, []string{"search"}),
				ltRestriction(ltKindGeography, []string{"US"}, nil),
			}
		})},
		{"unregistered_token_advisory_warns", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				{Kind: ltKindFunction, Permitted: []string{"flibbertigibbet"}, Advisory: true},
			}
		})},
		{"unregistered_token_binding_also_only_warns", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				{Kind: ltKindFunction, Permitted: []string{"flibbertigibbet"}, Advisory: false},
			}
		})},
		{"registered_token_binding_accepted_cleanly", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				{Kind: ltKindFunction, Permitted: []string{"ai-train"}, Advisory: false},
			}
		})},
		{"namespaced_token_bypasses_membership_on_other", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{ltRestriction(ltKindOther, []string{"thistlecomb:custom-use"}, nil)}
		})},
		{"bare_token_on_other_warns", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{ltRestriction(ltKindOther, []string{"custom-use"}, nil)}
		})},
	}
}

// obligationValidateCases cover obligation warnings and the report order.
func obligationValidateCases() []validateCase {
	return []validateCase{
		{"warnings_in_report_order", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindFunction, []string{"ai-train", "flib"}, []string{"blib"}),
				ltRestriction(ltKindGeography, []string{"US", "usa"}, nil),
				ltRestriction(ltKindUserType, []string{"robots"}, nil),
			}
			x.Obligations = []*forav1.Obligation{
				{
					Kind:    forav1.ObligationKind_OBLIGATION_KIND_OTHER,
					Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				},
				{
					Kind:    forav1.ObligationKind_OBLIGATION_KIND_ATTRIBUTION,
					Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				},
				{
					Kind:    forav1.ObligationKind_OBLIGATION_KIND_OTHER,
					Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				},
			}
		})},
		{"other_obligation_without_detail_warns", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Obligations = []*forav1.Obligation{
				{
					Kind:    forav1.ObligationKind_OBLIGATION_KIND_OTHER,
					Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				},
			}
		})},
		{"other_obligation_with_detail_accepted", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Obligations = []*forav1.Obligation{
				{
					Kind:    forav1.ObligationKind_OBLIGATION_KIND_OTHER,
					Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
					Detail:  proto.String("see appendix B"),
				},
			}
		})},
		{"attribution_obligation_without_detail_accepted", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Obligations = []*forav1.Obligation{
				{
					Kind:    forav1.ObligationKind_OBLIGATION_KIND_ATTRIBUTION,
					Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				},
			}
		})},
		// A restriction with no kind. The wire tier refuses it — kind is not_in [0] —
		// but this face runs the ingest tier alone, so the warning is reached and its
		// text is what the three languages had never been held to: Go formats the enum
		// and names the unset value, while a port interpolating the raw JSON string
		// would leave a gap where the kind should be. The messages here are the exact
		// bytes an Exchange puts in warnings[], so the difference is what a publisher
		// is told, not a rendering detail.
		{
			"unregistered_token_without_kind_names_the_unset_enum",
			ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
				x.Restrictions = []*forav1.Restriction{{Permitted: []string{"flibbertigibbet"}}}
			}),
		},
		{"empty_term_accepted", &forav1.LicenseTerm{}},
	}
}

// disjointValidateCases are the canonical-disjointness shapes a table of aliases
// cannot express.
func disjointValidateCases() []validateCase {
	return []validateCase{
		// The canonical-disjointness reject. The alias pairs are derived below; these
		// are the shapes a table of aliases cannot express.
		//
		// Two ALIASES of one token, neither of them the registered spelling — the
		// pairing the derived cases never produce, because they always pair an alias
		// with its canonical form.
		{
			"restriction_two_aliases_of_one_token_collide_rejected",
			ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
				x.Restrictions = []*forav1.Restriction{
					ltRestriction(ltKindFunction, []string{"adapt"}, []string{"derivative"}),
				}
			}),
		},
		// Case folding alone, with no alias in sight: the axis that folds DOWN, and
		// the axis that folds UP and registers no aliases at all.
		{"restriction_function_case_collides_rejected", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{ltRestriction(ltKindFunction, []string{"CRAWL"}, []string{"crawl"})}
		})},
		{"restriction_geography_case_collides_rejected", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{ltRestriction(ltKindGeography, []string{"us"}, []string{"US"})}
		})},
		// An axis with no canonicalisation rule at all. The check still runs there:
		// the fold returns the token unchanged and the comparison is plain equality,
		// which is the only tier a term meets on a server that never asked for the
		// wire tier.
		{"restriction_other_axis_exact_duplicate_rejected", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindOther, []string{"custom-use"}, []string{"custom-use"}),
			}
		})},
		// The RFC 8259 trim is part of the fold, so it can collide two spellings too.
		// Only a direct caller can reach this: the wire pattern forbids whitespace in
		// a token, so an entry carrying it never gets as far as the ingest tier.
		{
			"restriction_padded_token_collides_after_trim_rejected",
			ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
				x.Restrictions = []*forav1.Restriction{
					ltRestriction(ltKindFunction, []string{" crawl "}, []string{"crawl"}),
				}
			}),
		},
		// The other side of the rule: folding must not invent a collision. The
		// alias-bearing form of this case is an ENTRY vector, not one of these —
		// see alias_disjoint_after_fold_accepted for why.
		{"restriction_namespaced_tokens_disjoint_accepted", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindOther, []string{"thistlecomb:read"}, []string{"thistlecomb:write"}),
			}
		})},
	}
}

// scanOrderValidateCases pin which collision a term with several reports.
func scanOrderValidateCases() []validateCase {
	return []validateCase{
		// Scan order, both across restrictions and within one. A term with more than
		// one collision reports exactly one, and which one is not left to chance.
		{"restriction_second_restriction_collides_rejected", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindFunction, []string{"ai-train"}, []string{"search"}),
				ltRestriction(ltKindUserType, []string{"personal"}, []string{"individual"}),
			}
		})},
		{
			"restriction_collision_reports_first_permitted_site",
			ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
				x.Restrictions = []*forav1.Restriction{ltRestriction(ltKindFunction,
					[]string{"tdm", "scrape"}, []string{"crawl", "text-and-data-mining"})}
			}),
		},
		// Precedence against the checks that run before it.
		{
			"quota_metric_checked_before_restriction_collision",
			ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
				x.Quotas = []*forav1.Quota{
					{Metric: "frobnications", Limit: 10, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY},
				}
				x.Restrictions = []*forav1.Restriction{
					ltRestriction(ltKindFunction, []string{"scrape"}, []string{"crawl"}),
				}
			}),
		},
	}
}

// One case per REGISTERED ALIAS, derived from the generated vocabulary rather
// than listed, so an alias added to the proto brings its vector with it and the
// obligation to cover every alias pair cannot quietly rot. Each pairs the alias
// under permitted with its registered form under prohibited: two strings the
// wire tier reads as disjoint and the fold reads as one token.
//
// Every axis that CAN carry aliases is listed, not every axis that does today:
// GEOGRAPHY registers none, so it contributes nothing now and contributes a
// vector the day it registers one. Listing only the axes with aliases would have
// made the sentence above false for the axis nobody was thinking about, which is
// how this rule's own defect reached the catalog.
func aliasValidateCases() []validateCase {
	var cases []validateCase
	for _, axis := range []struct {
		name    string
		kind    forav1.RestrictionKind
		aliases map[string]string
	}{
		{"function", ltKindFunction, functiontokens.Aliases},
		{"geography", ltKindGeography, geographytokens.Aliases},
		{"user_type", ltKindUserType, usertypes.Aliases},
	} {
		for _, alias := range slices.Sorted(maps.Keys(axis.aliases)) {
			canonical := axis.aliases[alias]
			cases = append(cases, validateCase{
				fmt.Sprintf("restriction_alias_%s_%s_collides_rejected", axis.name, ltCaseToken(alias)),
				ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
					x.Restrictions = []*forav1.Restriction{
						ltRestriction(axis.kind, []string{alias}, []string{canonical}),
					}
				}),
			})
		}
	}
	return cases
}
