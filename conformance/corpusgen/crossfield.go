package main

import (
	"fmt"
	"sort"
	"strings"

	protovalidate "buf.build/go/protovalidate"
	"google.golang.org/protobuf/proto"

	"github.com/FORA-Protocol/protocol/conformance/genio"
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// writeCrossField emits conformance/corpus/crossfield.json: one invalid mutant
// per message-level (cross-field) CEL rule, each pinned to Go protovalidate's
// verdict. This is kept SEPARATE from cases.json on purpose — cases.json is the
// FIELD-level corpus the generated Pydantic/Zod clients are tested against today,
// and those generated schemas are field-level. The SDK L1 validator (helpers.Validate) is tested
// against THIS file; the TS and Python L1 validators (sdk/ts/src/crossfield.ts,
// sdk/python/fora_sdk/crossfield.py) replay it as their oracle, beside the field-level parity.
func writeCrossField(v protovalidate.Validator) {
	var mutants []crossMutant
	for _, group := range [][]crossMutant{
		pricingMutants(),
		registryDocumentMutants(),
		accountStatusMutants(),
		restrictionMutants(),
		reportingMutants(),
	} {
		mutants = append(mutants, group...)
	}

	cases := make([]CrossFieldCase, 0, len(mutants))
	for _, mt := range mutants {
		verr := v.Validate(mt.msg)
		if verr == nil {
			die("cross-field mutant %s did not violate any rule", mt.id)
		}
		ids := ruleIDs(verr)
		if !contains(ids, mt.want) {
			die("cross-field mutant %s expected rule %q, got %v", mt.id, mt.want, ids)
		}
		short := string(mt.msg.ProtoReflect().Descriptor().Name())
		cases = append(cases, mkCrossFieldCase(mt.id, short, mt.msg, ids))
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
	must(genio.WriteJSON("conformance/corpus/crossfield.json", cases))
	fmt.Printf("wrote %d cross-field cases -> conformance/corpus/crossfield.json\n", len(cases))
}

// crossMutant is one invalid message and the message CEL rule id it must trip.
type crossMutant struct {
	id   string
	msg  proto.Message
	want string // the message CEL rule id this mutant must trip
}

// pricingMutants are the mutants of: pricing and the offer-level pricing rules.
func pricingMutants() []crossMutant {
	return []crossMutant{
		{
			"Pricing/cel/per_unit_requires_unit",
			&forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_PER_UNIT, Rate: "0.05", Currency: "USD"},
			"pricing.per_unit.requires_unit",
		},
		{
			"Pricing/cel/free_zero_rate",
			&forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "5"},
			"pricing.free.zero_rate",
		},
		{
			// A metered offer may state no estimate (the purchase then charges
			// one unit), but an estimate it does state is positive: zero would
			// price the purchase at nothing.
			"Offer/cel/metered_estimate_positive/zero",
			meteredOffer(proto.Int32(0)),
			"offer.metered.estimate_positive",
		},
		{
			"Offer/cel/metered_estimate_positive/negative",
			meteredOffer(proto.Int32(-1)),
			"offer.metered.estimate_positive",
		},
		{
			// An offer states its price once, in Offer.pricing: a term that
			// carries pricing of its own is refused, even when the two prices
			// agree.
			"Offer/cel/terms_pricing_unset/same_price",
			func() *forav1.Offer {
				o := meteredOffer(proto.Int32(2500))
				o.Terms[0].Pricing = proto.Clone(o.Pricing).(*forav1.Pricing)
				return o
			}(),
			"offer.terms.pricing_unset",
		},
		{
			// A PER_UNIT term under FLAT offer pricing no longer makes the offer
			// metered — the metered rule reads Offer.pricing only — but the term's
			// pricing is refused for being there at all.
			"Offer/cel/terms_pricing_unset/per_unit_term",
			func() *forav1.Offer {
				o := meteredOffer(nil)
				o.Pricing = &forav1.Pricing{
					Model:    forav1.PricingModel_PRICING_MODEL_FLAT,
					Rate:     "1.00",
					Currency: "USD",
				}
				o.Terms[0].Pricing = &forav1.Pricing{
					Model:    forav1.PricingModel_PRICING_MODEL_PER_UNIT,
					Rate:     "0.00002",
					Currency: "USD",
					Unit:     proto.String("tokens"),
				}
				return o
			}(),
			"offer.terms.pricing_unset",
		},
	}
}

// registryDocumentMutants are the mutants of: the rules of the documents a registry serves.
func registryDocumentMutants() []crossMutant {
	return []crossMutant{
		{
			// A catalog term carries its price: absent Pricing is not free.
			"ResourceEntry/cel/terms_pricing_required",
			&forav1.ResourceEntry{
				Domain: "publisher.example",
				Path:   "/article",
				Terms:  []*forav1.LicenseTerm{{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED}},
			},
			"resource_entry.terms.pricing_required",
		},
		{
			"License/cel/digest_required_with_uri",
			&forav1.License{Id: proto.String("CC-BY-4.0"), Uri: proto.String("https://example.com/license")},
			"license.digest_required_with_uri",
		},
		{
			// field_errors is scoped to the schema refusal; any other reason
			// carrying it publishes member detail that does not apply.
			"RegistrationFailure/cel/field_errors_scoped_to_invalid_data",
			&forav1.RegistrationFailure{
				Reason:      forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_TERMS_DIGEST_STALE,
				FieldErrors: []*forav1.RegistrationFieldError{{Path: "/vat_id", Error: "required"}},
			},
			"registration_failure.field_errors_scoped_to_invalid_data",
		},
		{
			// The manifest mirror of the rule above: a digest with no document
			// address cannot be checked against anything.
			"WellKnownManifest/cel/terms_digest_requires_terms_uri",
			&forav1.WellKnownManifest{
				Ver:         forav1.ProtocolVersion,
				Role:        forav1.Role_ROLE_EXCHANGE,
				Domain:      "exchange.example",
				TermsDigest: proto.String("sha256:" + strings.Repeat("ab", 32)),
			},
			"well_known_manifest.terms_digest_requires_terms_uri",
		},
	}
}

// accountStatusMutants are the mutants of: the rules of GetAccountStatusResponse.
func accountStatusMutants() []crossMutant {
	return []crossMutant{
		{
			// The read-side mirror: the digest is what an ACCOUNT accepted, so it
			// cannot travel without the handle it hangs on. A client that read it
			// from an accountless response would hold an acceptance for an account
			// that does not exist.
			"GetAccountStatusResponse/cel/terms_digest_requires_billing_ref",
			&forav1.GetAccountStatusResponse{
				Ver:         forav1.ProtocolVersion,
				TermsDigest: proto.String("sha256:" + strings.Repeat("ab", 32)),
			},
			"get_account_status_response.terms_digest_requires_billing_ref",
		},
		{
			// A balance belongs to an account, so it needs the account handle.
			"GetAccountStatusResponse/cel/balances_requires_billing_ref",
			&forav1.GetAccountStatusResponse{
				Ver:      forav1.ProtocolVersion,
				Balances: []*forav1.Cost{{Amount: "10.00", Currency: "EUR"}},
			},
			"get_account_status_response.balances_requires_billing_ref",
		},
		{
			// Cost.amount accepts "", but a balance entry without an amount says
			// nothing.
			"GetAccountStatusResponse/cel/balances_entry_complete/empty_amount",
			&forav1.GetAccountStatusResponse{
				Ver:        forav1.ProtocolVersion,
				BillingRef: "acct-1",
				Balances:   []*forav1.Cost{{Amount: "", Currency: "EUR"}},
			},
			"get_account_status_response.balances_entry_complete",
		},
		{
			"GetAccountStatusResponse/cel/balances_entry_complete/lowercase_currency",
			&forav1.GetAccountStatusResponse{
				Ver:        forav1.ProtocolVersion,
				BillingRef: "acct-1",
				Balances:   []*forav1.Cost{{Amount: "10.00", Currency: "eur"}},
			},
			"get_account_status_response.balances_entry_complete",
		},
		{
			"GetAccountStatusResponse/cel/balances_no_unit_cost",
			&forav1.GetAccountStatusResponse{
				Ver:        forav1.ProtocolVersion,
				BillingRef: "acct-1",
				Balances:   []*forav1.Cost{{Amount: "10.00", Currency: "EUR", UnitCost: proto.String("0.01")}},
			},
			"get_account_status_response.balances_no_unit_cost",
		},
		{
			// unit_cost is proto3 optional: an empty string still counts as set.
			"GetAccountStatusResponse/cel/balances_no_unit_cost/empty_string",
			&forav1.GetAccountStatusResponse{
				Ver:        forav1.ProtocolVersion,
				BillingRef: "acct-1",
				Balances:   []*forav1.Cost{{Amount: "10.00", Currency: "EUR", UnitCost: proto.String("")}},
			},
			"get_account_status_response.balances_no_unit_cost",
		},
		{
			"GetAccountStatusResponse/cel/balances_currency_unique",
			&forav1.GetAccountStatusResponse{
				Ver:        forav1.ProtocolVersion,
				BillingRef: "acct-1",
				Balances:   []*forav1.Cost{{Amount: "10.00", Currency: "EUR"}, {Amount: "5.00", Currency: "EUR"}},
			},
			"get_account_status_response.balances_currency_unique",
		},
	}
}

// restrictionMutants are the mutants of: the rules of Restriction, Obligation and LicenseTerm.
func restrictionMutants() []crossMutant {
	freePricing := &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "0"}
	return []crossMutant{
		{
			"Restriction/cel/permitted_prohibited_disjoint",
			&forav1.Restriction{
				Kind:       forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION,
				Permitted:  []string{"ai-train"},
				Prohibited: []string{"ai-train"},
			},
			"restriction.permitted_prohibited_disjoint",
		},
		{
			"Obligation/cel/share_alike_requires_scope_license",
			&forav1.Obligation{
				Kind:    forav1.ObligationKind_OBLIGATION_KIND_SHARE_ALIKE,
				Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
			},
			"obligation.share_alike.requires_scope_license",
		},
		{
			"LicenseTerm/cel/reference_only_requires_uri",
			&forav1.LicenseTerm{Semantics: forav1.TermSemantics_TERM_SEMANTICS_REFERENCE_ONLY},
			"license_term.reference_only.requires_uri",
		},
		{
			"LicenseTerm/cel/one_restriction_per_kind",
			&forav1.LicenseTerm{
				Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
				Pricing:   freePricing,
				Restrictions: []*forav1.Restriction{
					{Kind: forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION, Permitted: []string{"ai-input"}},
					{Kind: forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION, Permitted: []string{"ai-train"}},
				},
			},
			"license_term.one_restriction_per_kind",
		},
		{
			"Obligation/cel/reporting_requires_reporting_kind",
			&forav1.Obligation{
				Kind:      forav1.ObligationKind_OBLIGATION_KIND_ATTRIBUTION,
				Trigger:   forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				Reporting: &forav1.ReportingObligation{},
			},
			"obligation.reporting.requires_reporting_kind",
		},
		{
			"Obligation/cel/reporting_no_endpoint",
			&forav1.Obligation{
				Kind:      forav1.ObligationKind_OBLIGATION_KIND_REPORTING,
				Trigger:   forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				Reporting: &forav1.ReportingObligation{Endpoint: proto.String("https://publisher.example/report")},
			},
			"obligation.reporting.no_endpoint",
		},
	}
}

// reportingMutants are the mutants of: the rules that tie reporting to the metering of a term.
func reportingMutants() []crossMutant {
	return []crossMutant{
		{
			// A term whose metering is NONE needs no report, so a REPORTING
			// obligation on it contradicts the term.
			"LicenseTerm/cel/reporting_metering_none",
			&forav1.LicenseTerm{
				Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
				Pricing: &forav1.Pricing{
					Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "0",
					Metering: forav1.PricingMetering_PRICING_METERING_NONE.Enum(),
				},
				Obligations: []*forav1.Obligation{
					{
						Kind:    forav1.ObligationKind_OBLIGATION_KIND_REPORTING,
						Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
					},
				},
			},
			"license_term.reporting.metering_none",
		},
		{
			// An offer whose term carries a REPORTING obligation must require a
			// report.
			"Offer/cel/reporting_required_by_term",
			func() *forav1.Offer {
				o := meteredOffer(nil)
				o.Terms[0].Obligations = []*forav1.Obligation{
					{
						Kind:    forav1.ObligationKind_OBLIGATION_KIND_REPORTING,
						Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
					},
				}
				return o
			}(),
			"offer.reporting.required_by_term",
		},
	}
}

// meteredOffer is a PER_UNIT offer, otherwise valid, whose pricing carries the
// given estimate (nil leaves it unset). The term carries no pricing: the offer
// states its price once, in Offer.pricing.
func meteredOffer(estimate *int32) *forav1.Offer {
	return &forav1.Offer{
		OfferId:  "offer-metered",
		Exchange: "exchange.example",
		Pricing: &forav1.Pricing{
			Model:             forav1.PricingModel_PRICING_MODEL_PER_UNIT,
			Rate:              "0.00002",
			Currency:          "USD",
			Unit:              proto.String("tokens"),
			EstimatedQuantity: estimate,
		},
		Terms: []*forav1.LicenseTerm{{
			Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
		}},
	}
}

// ── baseline construction ────────────────────────────────────────────────────
