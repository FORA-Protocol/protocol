package conformance

import (
	"slices"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// hex64 is a 64-digit hexadecimal string, the digest of a sha256 value.
const hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// validationCase is one constraint probe. An invalid case names the rule id it
// expects to fire (wantRule): asserting *which* rule rejected the message — not
// merely that some rule did — is what catches a case that passes for the wrong
// reason (a renamed field, a mis-anchored regex tripping a different rule). A
// valid case leaves wantRule empty.
type validationCase struct {
	name      string
	msg       proto.Message
	wantValid bool
	wantRule  string // the protovalidate rule id expected when !wantValid
}

// enumeratedTerms builds n minimal valid ENUMERATED terms, for the per-entry
// terms cap cases.
func enumeratedTerms(n int) []*forav1.LicenseTerm {
	out := make([]*forav1.LicenseTerm, 0, n)
	for i := 0; i < n; i++ {
		out = append(
			out,
			&forav1.LicenseTerm{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED, Pricing: freePricing()},
		)
	}
	return out
}

// exampleExchange is a valid recipient host for fixtures whose subject is some
// OTHER constraint. Every addressed request now carries `exchange`, so a case
// that omits it fails on the recipient rule instead of the rule it was written
// to exercise.
const exampleExchange = "exchange.example"

// meteredPricing is a PER_UNIT price per token with the given estimate (nil
// leaves it unset).
func meteredPricing(estimate *int32) *forav1.Pricing {
	return &forav1.Pricing{
		Model:             forav1.PricingModel_PRICING_MODEL_PER_UNIT,
		Unit:              proto.String("tokens"),
		Currency:          "USD",
		Rate:              "0.00002",
		EstimatedQuantity: estimate,
	}
}

// meteredOffer is an offer under the given offer pricing whose term carries no
// pricing, as every offer's term does: the offer's price is Offer.pricing.
func meteredOffer(pricing *forav1.Pricing) *forav1.Offer {
	return &forav1.Offer{
		OfferId: "of_metered", Exchange: exampleExchange, Pricing: pricing,
		Terms: []*forav1.LicenseTerm{{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED}},
	}
}

// pricedTermOffer is an offer under offerPricing whose term carries termPricing
// — a second copy of the price, which the offer.terms.pricing_unset rule
// refuses.
func pricedTermOffer(offerPricing, termPricing *forav1.Pricing) *forav1.Offer {
	return &forav1.Offer{
		OfferId: "of_priced_term", Exchange: exampleExchange, Pricing: offerPricing,
		Terms: []*forav1.LicenseTerm{{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED, Pricing: termPricing}},
	}
}

// exampleRequester is a valid Requester: query and purchase cases carry one, since the
// message is required on both.
func exampleRequester() *forav1.Requester {
	return &forav1.Requester{Id: "agent-1", Domain: "agent.example", Type: forav1.RequesterType_REQUESTER_TYPE_AGENT}
}

// reportingObligation is a REPORTING obligation with the given details.
func reportingObligation(r *forav1.ReportingObligation) *forav1.Obligation {
	return &forav1.Obligation{
		Kind:      forav1.ObligationKind_OBLIGATION_KIND_REPORTING,
		Trigger:   forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
		Reporting: r,
	}
}

// reportingOffer is a free offer whose term carries a REPORTING obligation,
// with the given Offer.reporting.
func reportingOffer(r *forav1.ReportingObligation) *forav1.Offer {
	return &forav1.Offer{
		OfferId:   "of_reporting",
		Exchange:  exampleExchange,
		Pricing:   freePricing(),
		Reporting: r,
		Terms: []*forav1.LicenseTerm{
			{
				Semantics:   forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
				Obligations: []*forav1.Obligation{reportingObligation(nil)},
			},
		},
	}
}

func freePricing() *forav1.Pricing {
	return &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "0"}
}

// unmeteredPricing is freePricing with its metering set to NONE: a price that needs
// no usage report.
func unmeteredPricing() *forav1.Pricing {
	p := freePricing()
	p.Metering = forav1.PricingMetering_PRICING_METERING_NONE.Enum()
	return p
}

// freeTerms is the single term a valid Offer sells. Offer.terms is bounded to
// exactly one — an offer IS one licensing arrangement — so a fixture offer
// carries the term it sells rather than an empty list. The term carries no
// pricing: the offer's price is Offer.pricing.
func freeTerms() []*forav1.LicenseTerm {
	return []*forav1.LicenseTerm{{
		Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
	}}
}

func gen65() []string {
	s := make([]string, 65)
	for i := range s {
		s[i] = "tok"
	}
	return s
}

// licensingCases is every licensing case: the rules of the licensing core, by message.
func licensingCases() []validationCase {
	return slices.Concat(
		licensingCasesPart1(),
		licensingCasesPart2(),
		licensingCasesPart3(),
		licensingCasesPart4(),
		licensingCasesPart5(),
		licensingCasesPart6(),
		licensingCasesPart7(),
		licensingCasesPart8(),
		licensingCasesPart9(),
		licensingCasesPart10(),
		licensingCasesPart11(),
		licensingCasesPart12(),
		licensingCasesPart13(),
		licensingCasesPart14(),
		licensingCasesPart15(),
	)
}

// idempotencyCases is every case of the idempotency-key rule.
func idempotencyCases() []validationCase {
	return slices.Concat(
		idempotencyCasesPart1(),
		idempotencyCasesPart2(),
	)
}

// errorDetailCases is every case of the error-detail messages.
func errorDetailCases() []validationCase {
	return slices.Concat(
		errorDetailCasesPart1(),
		errorDetailCasesPart2(),
		errorDetailCasesPart3(),
	)
}

// transactionWithKey is a valid one-item transaction request, carrying the idempotency key.
func transactionWithKey(key string) *forav1.TransactionRequest {
	return &forav1.TransactionRequest{
		IdempotencyKey: key,
		Requester:      exampleRequester(),
		Items: []*forav1.TransactionItem{
			{
				Offer: &forav1.Offer{
					OfferId:  "of_1",
					Exchange: exampleExchange,
					Pricing:  freePricing(),
					Terms:    freeTerms(),
				},
			},
		},
	}
}
