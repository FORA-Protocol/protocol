package conformance

import (
	"strings"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// licensingCasesPart1 is part of the licensing cases.
func licensingCasesPart1() []validationCase {
	return []validationCase{
		// License.uri_digest — strong-hash structure only.
		{"uri_digest empty ok", &forav1.License{UriDigest: proto.String("")}, true, ""},
		{"uri_digest sha256 ok", &forav1.License{UriDigest: proto.String("sha256:" + hex64)}, true, ""},
		{"uri_digest md5 rejected", &forav1.License{UriDigest: proto.String("md5:" + hex64)}, false, "string.pattern"},
		{
			"uri_digest sha256 wrong length",
			&forav1.License{UriDigest: proto.String("sha256:dead")},
			false,
			"string.pattern",
		},
		{
			"uri_digest sha256 non-hex",
			&forav1.License{UriDigest: proto.String("sha256:" + "g" + hex64[1:])},
			false,
			"string.pattern",
		},

		// Pricing message-level CEL: PER_UNIT⇒unit set; FREE⇒rate 0.
		{
			"pricing per_unit with unit ok",
			&forav1.Pricing{
				Model:    forav1.PricingModel_PRICING_MODEL_PER_UNIT,
				Unit:     proto.String("tokens"),
				Currency: "USD",
				Rate:     "0.05",
			},
			true,
			"",
		},
		{
			"pricing per_unit without unit rejected",
			&forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_PER_UNIT, Currency: "USD", Rate: "0.05"},
			false,
			"pricing.per_unit.requires_unit",
		},
		{
			"pricing free zero rate ok",
			&forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "0"},
			true,
			"",
		},
		{
			"pricing free nonzero rate rejected",
			&forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "1.0"},
			false,
			"pricing.free.zero_rate",
		},

		// Offer message-level CEL: a metered offer may state an estimate on its
		// own pricing, positive when stated, and the offer's term carries no
		// pricing at all.
		{"offer metered with estimate ok", meteredOffer(meteredPricing(proto.Int32(2500))), true, ""},
		{"offer metered without estimate ok", meteredOffer(meteredPricing(nil)), true, ""},
		{
			"offer metered zero estimate rejected",
			meteredOffer(meteredPricing(proto.Int32(0))),
			false,
			"offer.metered.estimate_positive",
		},
	}
}

// licensingCasesPart2 is part of the licensing cases.
func licensingCasesPart2() []validationCase {
	return []validationCase{
		{
			"offer metered negative estimate rejected",
			meteredOffer(meteredPricing(proto.Int32(-5))),
			false,
			"offer.metered.estimate_positive",
		},
		{
			"offer flat without estimate ok",
			&forav1.Offer{
				OfferId:  "of_flat",
				Exchange: exampleExchange,
				Pricing:  &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FLAT, Rate: "1", Currency: "USD"},
				Terms:    freeTerms(),
			},
			true,
			"",
		},
		// Offer.terms carries no pricing: the price is stated once, in
		// Offer.pricing. The metered rule reads Offer.pricing only, so a PER_UNIT
		// term under FLAT offer pricing is refused for the term's pricing alone.
		{
			"offer term with pricing rejected",
			pricedTermOffer(meteredPricing(proto.Int32(2500)), meteredPricing(proto.Int32(2500))),
			false,
			"offer.terms.pricing_unset",
		},
		{
			"offer term with free pricing rejected",
			pricedTermOffer(freePricing(), freePricing()),
			false,
			"offer.terms.pricing_unset",
		},
		{
			"offer per_unit term under flat pricing rejected",
			pricedTermOffer(
				&forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FLAT, Rate: "1", Currency: "USD"},
				meteredPricing(nil),
			),
			false,
			"offer.terms.pricing_unset",
		},
		{
			"transaction with priced offer term rejected",
			&forav1.TransactionRequest{
				IdempotencyKey: "idem-tx-p",
				Requester:      exampleRequester(),
				Items:          []*forav1.TransactionItem{{Offer: pricedTermOffer(freePricing(), freePricing())}},
			},
			false,
			"offer.terms.pricing_unset",
		},
		{
			"transaction with unestimated metered offer ok",
			&forav1.TransactionRequest{
				IdempotencyKey: "idem-tx-m",
				Requester:      exampleRequester(),
				Items:          []*forav1.TransactionItem{{Offer: meteredOffer(meteredPricing(nil))}},
			},
			true,
			"",
		},
	}
}

// licensingCasesPart3 is part of the licensing cases.
func licensingCasesPart3() []validationCase {
	return []validationCase{
		{
			"transaction with zero-estimate metered offer rejected",
			&forav1.TransactionRequest{
				IdempotencyKey: "idem-tx-z",
				Requester:      exampleRequester(),
				Items:          []*forav1.TransactionItem{{Offer: meteredOffer(meteredPricing(proto.Int32(0)))}},
			},
			false,
			"offer.metered.estimate_positive",
		},

		// Pricing.unit format: empty / bare-dashed / vendor:namespaced.
		{
			"pricing unit bare ok",
			&forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_PER_UNIT, Unit: proto.String("sq-km"), Rate: "1"},
			true,
			"",
		},
		{
			"pricing unit vendor ok",
			&forav1.Pricing{
				Model: forav1.PricingModel_PRICING_MODEL_PER_UNIT,
				Unit:  proto.String("thistlecomb:widgets"),
				Rate:  "1",
			},
			true,
			"",
		},
		{
			"pricing unit with space rejected",
			&forav1.Pricing{
				Model: forav1.PricingModel_PRICING_MODEL_PER_UNIT,
				Unit:  proto.String("two words"),
				Rate:  "1",
			},
			false,
			"string.pattern",
		},

		// AcceptableRestriction.values charset + max_items.
		{
			"acceptable values ok",
			&forav1.AcceptableRestriction{
				Axis:   forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION,
				Values: []string{"ai-train", "ai-input"},
			},
			true,
			"",
		},
		{
			"acceptable values space rejected",
			&forav1.AcceptableRestriction{
				Axis:   forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION,
				Values: []string{"ai train"},
			},
			false,
			"string.pattern",
		},
		{
			"acceptable values too many rejected",
			&forav1.AcceptableRestriction{Axis: forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION, Values: gen65()},
			false,
			"repeated.max_items",
		},
	}
}

// licensingCasesPart4 is part of the licensing cases.
func licensingCasesPart4() []validationCase {
	return []validationCase{
		// Restriction.permitted/prohibited charset.
		{
			"restriction permitted ok",
			&forav1.Restriction{
				Kind:      forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION,
				Permitted: []string{"ai-input"},
			},
			true,
			"",
		},
		{
			"restriction permitted control-char rejected",
			&forav1.Restriction{
				Kind:      forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION,
				Permitted: []string{"bad\ttoken"},
			},
			false,
			"string.pattern",
		},
		{
			"restriction prohibited ok",
			&forav1.Restriction{
				Kind:       forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION,
				Prohibited: []string{"ai-train"},
			},
			true,
			"",
		},
		{
			"restriction prohibited space rejected",
			&forav1.Restriction{
				Kind:       forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION,
				Prohibited: []string{"ai train"},
			},
			false,
			"string.pattern",
		},

		// ResourceEntry envelope — the catalog URI is domain + path by
		// concatenation, so both halves carry a shape; the lists carry caps.
		{
			"resource entry minimal ok",
			&forav1.ResourceEntry{Domain: "publisher.example", Path: "/premium/article-42.html"},
			true,
			"",
		},
		{"resource entry domain with port ok", &forav1.ResourceEntry{Domain: "edge:8787", Path: "/x"}, true, ""},
		{"resource entry single-label domain ok", &forav1.ResourceEntry{Domain: "x", Path: "/x"}, true, ""},
		{
			"resource entry domain with scheme rejected",
			&forav1.ResourceEntry{Domain: "https://publisher.example", Path: "/x"},
			false,
			"string.pattern",
		},
		{
			"resource entry domain with path rejected",
			&forav1.ResourceEntry{Domain: "publisher.example/premium", Path: "/x"},
			false,
			"string.pattern",
		},
	}
}

// licensingCasesPart5 is part of the licensing cases.
func licensingCasesPart5() []validationCase {
	return []validationCase{
		{
			"resource entry domain with userinfo rejected",
			&forav1.ResourceEntry{Domain: "u@publisher.example", Path: "/x"},
			false,
			"string.pattern",
		},
		{
			"resource entry empty domain rejected",
			&forav1.ResourceEntry{Domain: "", Path: "/x"},
			false,
			"string.pattern",
		},
		{
			"resource entry path without leading slash rejected",
			&forav1.ResourceEntry{Domain: "publisher.example", Path: "premium/x"},
			false,
			"string.pattern",
		},
		{
			"resource entry path with query rejected",
			&forav1.ResourceEntry{Domain: "publisher.example", Path: "/x?y=1"},
			false,
			"string.pattern",
		},
		{
			"resource entry path with fragment rejected",
			&forav1.ResourceEntry{Domain: "publisher.example", Path: "/x#top"},
			false,
			"string.pattern",
		},
		{
			"resource entry path with space rejected",
			&forav1.ResourceEntry{Domain: "publisher.example", Path: "/a b"},
			false,
			"string.pattern",
		},
		{
			"resource entry empty path rejected",
			&forav1.ResourceEntry{Domain: "publisher.example", Path: ""},
			false,
			"string.min_len",
		},
		{
			"resource entry title at cap ok",
			&forav1.ResourceEntry{
				Domain: "publisher.example",
				Path:   "/x",
				Title:  proto.String(strings.Repeat("t", 512)),
			},
			true,
			"",
		},
		{
			"resource entry title over cap rejected",
			&forav1.ResourceEntry{
				Domain: "publisher.example",
				Path:   "/x",
				Title:  proto.String(strings.Repeat("t", 513)),
			},
			false,
			"string.max_len",
		},
	}
}

// licensingCasesPart6 is part of the licensing cases.
func licensingCasesPart6() []validationCase {
	return []validationCase{
		{
			"resource entry negative word count rejected",
			&forav1.ResourceEntry{Domain: "publisher.example", Path: "/x", WordCount: proto.Int32(-1)},
			false,
			"int32.gte",
		},
		{
			"resource entry 32 terms ok",
			&forav1.ResourceEntry{Domain: "publisher.example", Path: "/x", Terms: enumeratedTerms(32)},
			true,
			"",
		},
		// A catalog term carries its price; the rule is the entry's, because an
		// offer's term carries none.
		{
			"resource entry term missing pricing rejected",
			&forav1.ResourceEntry{
				Domain: "publisher.example",
				Path:   "/x",
				Terms:  []*forav1.LicenseTerm{{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED}},
			},
			false,
			"resource_entry.terms.pricing_required",
		},
		{
			"resource entry 33 terms rejected",
			&forav1.ResourceEntry{Domain: "publisher.example", Path: "/x", Terms: enumeratedTerms(33)},
			false,
			"repeated.max_items",
		},

		// Catalog request lists — an empty push or removal asks for nothing.
		{
			"push request with one entry ok",
			&forav1.PushResourcesRequest{
				Exchange: exampleExchange,
				Entries:  []*forav1.ResourceEntry{{Domain: "publisher.example", Path: "/x"}},
			},
			true,
			"",
		},
		{
			"push request without entries rejected",
			&forav1.PushResourcesRequest{Exchange: exampleExchange},
			false,
			"repeated.min_items",
		},
		{
			"remove request with one resource ok",
			&forav1.RemoveResourcesRequest{
				Exchange:  exampleExchange,
				Resources: []*forav1.ResourceRef{{Domain: "publisher.example", Path: "/x"}},
			},
			true,
			"",
		},
		{
			"remove request without resources rejected",
			&forav1.RemoveResourcesRequest{Exchange: exampleExchange},
			false,
			"repeated.min_items",
		},
	}
}
