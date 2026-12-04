package main

import (
	"strings"

	"google.golang.org/protobuf/proto"

	foraadminv1 "github.com/FORA-Protocol/protocol/gen/go/fora/admin/v1"
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// seeds are valid baseline instances for messages whose cross-field CEL (or
// required sub-message) auto-fill cannot satisfy. A seed is a valid EXAMPLE, not
// a restatement of any rule. Auto-fill handles everything else; a message that
// auto-fill cannot make valid AND has no seed fails the run loudly.
func seeds() map[string]proto.Message {
	pricing, offer, requester := seedPricing, seedOffer, seedRequester
	return map[string]proto.Message{
		"Pricing": pricing(),
		"License": &forav1.License{Id: proto.String("CC-BY-4.0")},
		"Restriction": &forav1.Restriction{
			Kind:      forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION,
			Permitted: []string{"ai-input"},
		},
		"Obligation": &forav1.Obligation{
			Kind:    forav1.ObligationKind_OBLIGATION_KIND_ATTRIBUTION,
			Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
		},
		"Quota": &forav1.Quota{
			Metric: "accesses",
			Limit:  1,
			Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY,
		},
		"LicenseTerm": &forav1.LicenseTerm{
			Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
			Pricing:   pricing(),
		},
		"AcceptableRestriction": &forav1.AcceptableRestriction{
			Axis:   forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION,
			Values: []string{"ai-train"},
		},
		"DisputeRequest": &forav1.DisputeRequest{
			IdempotencyKey: "idem-dr",
			Exchange:       "exchange.example",
			Reason:         forav1.DisputeReason_DISPUTE_REASON_CONTENT_MISMATCH,
		},
		// Reflected-Offer execute contract (items-only): Offer is
		// the required sub-message of TransactionItem (auto-fill needs its seed),
		// and TransactionRequest needs a valid 1-item items[] baseline because its
		// items field is now repeated.min_items=1 (single-offer mode removed).
		"Offer":     offer(),
		"Requester": requester(),
		"TransactionRequest": &forav1.TransactionRequest{
			IdempotencyKey: "idem-tx",
			Requester:      requester(),
			Items:          []*forav1.TransactionItem{{Offer: offer()}},
		},
		"AgentRequestAcceptancePayload": &forav1.AgentRequestAcceptancePayload{
			Items: []*forav1.AgentRequestAcceptanceItem{{
				OfferSig: "offer-signature",
				Exchange: "exchange.example",
			}},
			RequesterId: "agent-seed", IdempotencyKey: "idem-tx",
		},
		// fora.admin.v1 payloads embedded (required) in the setter request/response
		// envelopes. RequiredFields MUST be exactly ["x"]: the repeated.unique
		// duplicate_item edge appends the auto-filled good item (stringSamples[0]=="x")
		// and relies on the baseline already holding it, so the mutant is ["x","x"].
		// The refusal that carries per-member detail. Auto-fill would pick the
		// FIRST allowed reason (DOMAIN_NOT_VERIFIED) and still populate
		// field_errors, publishing as VALID the pairing the field comment rules
		// out — and the branch's own reason would reach no corpus case, so a
		// client that dropped it would stay green. The empty path is the
		// whole-object failure (oneOf, minProperties) that belongs to no single
		// member; seeding it pins that accept boundary in all three languages.
		"RegistrationFailure": &forav1.RegistrationFailure{
			Reason: forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA,
			FieldErrors: []*forav1.RegistrationFieldError{
				{Path: "", Error: "matched 2 branches of oneOf, exactly 1 required"},
			},
		},
		// terms_digest pins the document at terms_uri, so the two are joined by a
		// message CEL rule. Auto-fill populates terms_digest (it carries a pattern)
		// but never terms_uri (no field rule to trigger on), which is precisely the
		// shape a seed exists for. Seeding BOTH also keeps the terms_digest pattern
		// mutants honest: they trip the pattern alone rather than the pattern and
		// the cross-field rule together.
		"WellKnownManifest": &forav1.WellKnownManifest{
			Ver:         forav1.ProtocolVersion,
			Role:        forav1.Role_ROLE_EXCHANGE,
			Domain:      "exchange.example",
			TermsUri:    proto.String("https://exchange.example/terms"),
			TermsDigest: proto.String("sha256:" + strings.Repeat("ab", 32)),
		},
		// The read side of the same digest, and the same auto-fill shape: terms_digest
		// carries a pattern so auto-fill populates it, billing_ref is a plain string
		// with no field rule so auto-fill leaves it empty, and the pair is joined by a
		// message CEL rule — an accepted digest hangs on an account. Seeding both keeps
		// the terms_digest pattern mutants honest here too: they trip the pattern
		// alone rather than the pattern and the cross-field rule together.
		"GetAccountStatusResponse": &forav1.GetAccountStatusResponse{
			Ver:         forav1.ProtocolVersion,
			BillingRef:  "acct-seed",
			Active:      true,
			TermsDigest: proto.String("sha256:" + strings.Repeat("ab", 32)),
		},
		"TenantFeeRate":   &foraadminv1.TenantFeeRate{TenantId: "tenant-seed", FeeRateBps: 0},
		"ReportingPolicy": &foraadminv1.ReportingPolicy{TenantId: "tenant-seed", RequiredFields: []string{"x"}},
	}
}

// seedPricing is a FREE pricing, the smallest one that satisfies its cross-field rules.
func seedPricing() *forav1.Pricing {
	return &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "0"}
}

// seedOffer is a valid offer with one term. Exchange is presence-enforced on Offer (it is
// the execute-routing target and the audience statement of a TransactionRequest), so a seed
// without it is not a valid baseline — seeds bypass auto-fill entirely. terms is bounded to
// exactly one: an offer IS one licensing arrangement, so the baseline carries the single
// term it sells rather than an empty list. The term carries no pricing: the offer states
// its price once, in Offer.pricing.
func seedOffer() *forav1.Offer {
	return &forav1.Offer{
		OfferId:  "offer-seed",
		Exchange: "exchange.example",
		Pricing:  seedPricing(),
		Terms: []*forav1.LicenseTerm{{
			Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
		}},
	}
}

// seedRequester is the required sub-message of ResourceQuery, DiscoveryRequest and
// TransactionRequest, so auto-fill needs its seed. It is exactly the Requester the
// auto-fill built before the field was required, so the Requester/* cases are unchanged.
func seedRequester() *forav1.Requester {
	return &forav1.Requester{
		Id:     "x",
		Domain: "x",
		Type:   forav1.RequesterType_REQUESTER_TYPE_AGENT,
		Scopes: []string{"x"},
	}
}
