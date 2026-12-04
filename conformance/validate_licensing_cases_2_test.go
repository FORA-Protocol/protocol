package conformance

import (
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// licensingCasesPart7 is part of the licensing cases.
func licensingCasesPart7() []validationCase {
	return []validationCase{
		{
			"remove request with only deprecated paths rejected",
			&forav1.RemoveResourcesRequest{Exchange: exampleExchange, Paths: []string{"/x"}},
			false,
			"repeated.min_items",
		},
		{
			"remove request relative path rejected",
			&forav1.RemoveResourcesRequest{
				Exchange:  exampleExchange,
				Resources: []*forav1.ResourceRef{{Domain: "publisher.example", Path: "x"}},
			},
			false,
			"string.pattern",
		},
		{
			"remove request schemed domain rejected",
			&forav1.RemoveResourcesRequest{
				Exchange:  exampleExchange,
				Resources: []*forav1.ResourceRef{{Domain: "https://publisher.example", Path: "/x"}},
			},
			false,
			"string.pattern",
		},

		// Quota.metric format — bare-dashed or vendor:namespaced; empty rejected.
		// window set so the only variable under test is metric.
		{
			"quota metric bare ok",
			&forav1.Quota{Metric: "display-words", Limit: 1, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY},
			true,
			"",
		},
		{
			"quota metric vendor ok",
			&forav1.Quota{Metric: "thistlecomb:frames", Limit: 1, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY},
			true,
			"",
		},
		{
			"quota metric empty rejected",
			&forav1.Quota{Metric: "", Limit: 1, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY},
			false,
			"string.pattern",
		},
		{
			"quota metric space rejected",
			&forav1.Quota{Metric: "two words", Limit: 1, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY},
			false,
			"string.pattern",
		},

		// License.uri present requires uri_digest (any semantics).
		{"license no uri ok", &forav1.License{Id: proto.String("CC-BY-4.0")}, true, ""},
		{
			"license uri with digest ok",
			&forav1.License{Uri: proto.String("https://x.example/lic"), UriDigest: proto.String("sha256:" + hex64)},
			true,
			"",
		},
	}
}

// licensingCasesPart8 is part of the licensing cases.
func licensingCasesPart8() []validationCase {
	return []validationCase{
		{
			"license uri without digest rejected",
			&forav1.License{Uri: proto.String("https://x.example/lic")},
			false,
			"license.digest_required_with_uri",
		},

		// LicenseTerm presence invariants (REFERENCE_ONLY needs license.uri).
		// Whether pricing is required depends on the message holding the term
		// — required on ResourceEntry.terms, unset on Offer.terms — so a term on
		// its own is valid either way.
		{
			"term enumerated with pricing ok",
			&forav1.LicenseTerm{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED, Pricing: freePricing()},
			true,
			"",
		},
		{
			"term without pricing ok",
			&forav1.LicenseTerm{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED},
			true,
			"",
		},
		{
			"term reference_only with license uri ok",
			&forav1.LicenseTerm{
				Semantics: forav1.TermSemantics_TERM_SEMANTICS_REFERENCE_ONLY,
				Pricing:   freePricing(),
				License: &forav1.License{
					Uri:       proto.String("https://x.example/lic"),
					UriDigest: proto.String("sha256:" + hex64),
				},
			},
			true,
			"",
		},
		{
			"term reference_only without license uri rejected",
			&forav1.LicenseTerm{Semantics: forav1.TermSemantics_TERM_SEMANTICS_REFERENCE_ONLY, Pricing: freePricing()},
			false,
			"license_term.reference_only.requires_uri",
		},

		// license-term coherence rules.
		{
			"restriction disjoint ok",
			&forav1.Restriction{
				Kind:       forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION,
				Permitted:  []string{"ai-input"},
				Prohibited: []string{"ai-train"},
			},
			true,
			"",
		},
		{
			"restriction overlap rejected",
			&forav1.Restriction{
				Kind:       forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION,
				Permitted:  []string{"ai-input"},
				Prohibited: []string{"ai-input"},
			},
			false,
			"restriction.permitted_prohibited_disjoint",
		},
	}
}

// licensingCasesPart9 is part of the licensing cases.
func licensingCasesPart9() []validationCase {
	return []validationCase{
		{
			"term one restriction per kind ok",
			&forav1.LicenseTerm{
				Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
				Pricing:   freePricing(),
				Restrictions: []*forav1.Restriction{
					{Kind: forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION},
					{Kind: forav1.RestrictionKind_RESTRICTION_KIND_GEOGRAPHY},
				},
			},
			true,
			"",
		},
		{
			"term duplicate restriction kind rejected",
			&forav1.LicenseTerm{
				Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
				Pricing:   freePricing(),
				Restrictions: []*forav1.Restriction{
					{Kind: forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION},
					{Kind: forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION},
				},
			},
			false,
			"license_term.one_restriction_per_kind",
		},
		{
			"quota limit ok",
			&forav1.Quota{Metric: "accesses", Limit: 1, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY},
			true,
			"",
		},
		{
			"quota limit zero rejected",
			&forav1.Quota{Metric: "accesses", Limit: 0, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY},
			false,
			"int64.gte",
		},
		{
			"obligation share_alike with spdx id ok",
			&forav1.Obligation{
				Kind:         forav1.ObligationKind_OBLIGATION_KIND_SHARE_ALIKE,
				Trigger:      forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				ScopeLicense: &forav1.License{Id: proto.String("CC-BY-SA-4.0")},
			},
			true,
			"",
		},
		{
			"obligation share_alike without scope_license rejected",
			&forav1.Obligation{
				Kind:    forav1.ObligationKind_OBLIGATION_KIND_SHARE_ALIKE,
				Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
			},
			false,
			"obligation.share_alike.requires_scope_license",
		},
	}
}

// licensingCasesPart10 is part of the licensing cases.
func licensingCasesPart10() []validationCase {
	return []validationCase{
		{
			"obligation share_alike scope_license uri+digest ok",
			&forav1.Obligation{
				Kind:    forav1.ObligationKind_OBLIGATION_KIND_SHARE_ALIKE,
				Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				ScopeLicense: &forav1.License{
					Uri:       proto.String("https://creativecommons.org/licenses/by-sa/4.0/"),
					UriDigest: proto.String("sha256:" + hex64),
				},
			},
			true,
			"",
		},
		{
			"obligation share_alike scope_license uri without digest rejected",
			&forav1.Obligation{
				Kind:         forav1.ObligationKind_OBLIGATION_KIND_SHARE_ALIKE,
				Trigger:      forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				ScopeLicense: &forav1.License{Uri: proto.String("https://creativecommons.org/licenses/by-sa/4.0/")},
			},
			false,
			"license.digest_required_with_uri",
		},

		// REPORTING obligations: reporting only on that kind, no endpoint on a term,
		// not on a NONE-metered term, and an offer selling one requires a report.
		{
			"obligation reporting with window ok",
			reportingObligation(
				&forav1.ReportingObligation{
					Window:         durationpb.New(30 * 24 * time.Hour),
					RequiredFields: []string{"consumed_quantity"},
				},
			),
			true,
			"",
		},
		{"obligation reporting without details ok", reportingObligation(nil), true, ""},
		{
			"obligation reporting on attribution rejected",
			&forav1.Obligation{
				Kind:      forav1.ObligationKind_OBLIGATION_KIND_ATTRIBUTION,
				Trigger:   forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE,
				Reporting: &forav1.ReportingObligation{},
			},
			false,
			"obligation.reporting.requires_reporting_kind",
		},
		{
			"obligation reporting with endpoint rejected",
			reportingObligation(
				&forav1.ReportingObligation{Endpoint: proto.String("https://publisher.example/report")},
			),
			false,
			"obligation.reporting.no_endpoint",
		},
	}
}

// licensingCasesPart11 is part of the licensing cases.
func licensingCasesPart11() []validationCase {
	return []validationCase{
		{
			"term reporting under online metering ok",
			&forav1.LicenseTerm{
				Semantics:   forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
				Pricing:     freePricing(),
				Obligations: []*forav1.Obligation{reportingObligation(nil)},
			},
			true,
			"",
		},
		{
			"term reporting under none metering rejected",
			&forav1.LicenseTerm{
				Semantics:   forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
				Pricing:     unmeteredPricing(),
				Obligations: []*forav1.Obligation{reportingObligation(nil)},
			},
			false,
			"license_term.reporting.metering_none",
		},
		{
			"offer selling a reporting term with reporting required ok",
			reportingOffer(&forav1.ReportingObligation{Required: true}),
			true,
			"",
		},
		{
			"offer selling a reporting term without reporting rejected",
			reportingOffer(nil),
			false,
			"offer.reporting.required_by_term",
		},
		{
			"offer selling a reporting term with reporting not required rejected",
			reportingOffer(&forav1.ReportingObligation{Required: false}),
			false,
			"offer.reporting.required_by_term",
		},

		// Required-enum discriminators — UNSPECIFIED (zero) is never a valid value.
		// These guard the gap where the conditional coherence CELs above are
		// vacuously satisfied by an unset discriminator.
		{"term semantics unspecified rejected", &forav1.LicenseTerm{Pricing: freePricing()}, false, "enum.not_in"},
		{"pricing model unspecified rejected", &forav1.Pricing{Rate: "0"}, false, "enum.not_in"},
		{
			"restriction kind unspecified rejected",
			&forav1.Restriction{Permitted: []string{"ai-input"}},
			false,
			"enum.not_in",
		},
		{
			"obligation kind unspecified rejected",
			&forav1.Obligation{Trigger: forav1.ObligationTrigger_OBLIGATION_TRIGGER_ON_USE},
			false,
			"enum.not_in",
		},
		{"quota window unspecified rejected", &forav1.Quota{Metric: "accesses", Limit: 1}, false, "enum.not_in"},
		{
			"obligation trigger unspecified rejected",
			&forav1.Obligation{Kind: forav1.ObligationKind_OBLIGATION_KIND_ATTRIBUTION},
			false,
			"enum.not_in",
		},
	}
}

// licensingCasesPart12 is part of the licensing cases.
func licensingCasesPart12() []validationCase {
	return []validationCase{
		// Discriminator + format CELs on messages OUTSIDE the licensing core. The
		// rules are identical in shape to the ones above; covering them here keeps
		// TestCELRuleCoverage's completeness assertion green for the whole proto,
		// not just the licensing subtree.
		{
			"authorized_exchange relationship set ok",
			&forav1.AuthorizedExchange{
				Domain:       exampleExchange,
				Relationship: forav1.ProviderRelationship_PROVIDER_RELATIONSHIP_DIRECT,
			},
			true,
			"",
		},
		{
			"authorized_exchange relationship unspecified rejected",
			&forav1.AuthorizedExchange{Domain: exampleExchange},
			false,
			"enum.not_in",
		},
		{
			"requester type set ok",
			&forav1.Requester{Id: "agent-1", Domain: "agent.example", Type: forav1.RequesterType_REQUESTER_TYPE_AGENT},
			true,
			"",
		},
		{
			"requester type unspecified rejected",
			&forav1.Requester{Id: "agent-1", Domain: "agent.example"},
			false,
			"enum.not_in",
		},
		// The acceptance signatures name the requester, so both halves of it are
		// required: an empty id or domain would let the signed bytes name nobody.
		{
			"requester id empty rejected",
			&forav1.Requester{Domain: "agent.example", Type: forav1.RequesterType_REQUESTER_TYPE_AGENT},
			false,
			"string.min_len",
		},
		{
			"requester id over 255 rejected",
			&forav1.Requester{
				Id:     strings.Repeat("a", 256),
				Domain: "agent.example",
				Type:   forav1.RequesterType_REQUESTER_TYPE_AGENT,
			},
			false,
			"string.max_len",
		},
		{
			"requester id at 255 ok",
			&forav1.Requester{
				Id:     strings.Repeat("a", 255),
				Domain: "agent.example",
				Type:   forav1.RequesterType_REQUESTER_TYPE_AGENT,
			},
			true,
			"",
		},
	}
}
