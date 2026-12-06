package helpers

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"google.golang.org/protobuf/proto"
)

// buildLTFoldVectors emits the CanonicalRestrictionToken corpus. The non-ASCII
// inputs are the load-bearing rows: a port that reaches for its platform's
// Unicode lowercase folds U+212A into "k" and turns a homograph into a
// registered token.
func buildLTFoldVectors() []ltFoldVector {
	cases := []struct {
		name  string
		kind  forav1.RestrictionKind
		token string
	}{
		{"function_alias_tdm", ltKindFunction, "tdm"},
		{"function_alias_mixed_case_padded", ltKindFunction, "  Generative-AI "},
		{"function_registered_upper", ltKindFunction, "AI-INPUT"},
		{"function_unknown_lowercased", ltKindFunction, "Flibbertigibbet"},
		{"function_alias_derivative", ltKindFunction, "Derivative"},
		{"user_type_alias_business", ltKindUserType, "Business"},
		{"user_type_registered_untouched", ltKindUserType, "commercial_entity"},
		{"geography_lower_to_upper", ltKindGeography, "us"},
		{"geography_padded", ltKindGeography, " de "},
		{"geography_wildcard", ltKindGeography, "*"},
		{"geography_special_eea", ltKindGeography, "eea"},
		{"other_untouched", ltKindOther, "  Custom-Token "},
		{"unspecified_kind_untouched", ltKindUnspecified, "AI-Train"},
		{"kelvin_sign_not_folded", ltKindFunction, "KEEP"},
		{"dotted_capital_i_not_folded", ltKindFunction, "İnput"},
		{"eszett_not_folded", ltKindUserType, "STRAßE"},
		{"nbsp_not_trimmed", ltKindFunction, " tdm "},
		{"ideographic_space_not_trimmed", ltKindGeography, "　us　"},
		{"rfc8259_whitespace_trimmed", ltKindFunction, "\t\ntdm\r "},
		{"namespaced_lowercased_not_aliased", ltKindFunction, "Thistlecomb:Custom-Use"},
		{"empty", ltKindFunction, ""},
	}
	out := make([]ltFoldVector, 0, len(cases))
	for _, c := range cases {
		out = append(out, ltFoldVector{
			Name:      c.name,
			Kind:      c.kind.String(),
			Token:     c.token,
			Canonical: CanonicalRestrictionToken(c.kind, c.token), // REAL face
			Outcome:   vectorio.Accepted,
		})
	}
	return out
}

// buildLTNormalizeVectors emits the NormalizeLicenseTerm corpus and asserts, for
// every case, that the face is idempotent: normalising the normalised term
// changes nothing.
func buildLTNormalizeVectors(t *testing.T) []ltNormalizeVector {
	t.Helper()
	cases := []struct {
		name string
		term *forav1.LicenseTerm
	}{
		{"function_permitted_aliases", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindFunction, []string{"generative-ai", "train-ai", "tdm"}, nil),
			}
		})},
		{"function_prohibited_aliases", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindFunction, nil, []string{"scrape", "copy", "adapt", "derivative"}),
			}
		})},
		{"function_mixed_case_padding", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindFunction, []string{"  Generative-AI ", "AI-INPUT"}, nil),
			}
		})},
		{"user_type_aliases", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindUserType, []string{"personal", "business", "enterprise"}, nil),
			}
		})},
		{"geography_upper", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindGeography, []string{"us", " de ", "eu", "*"}, nil),
			}
		})},
		{"other_untouched", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindOther, []string{"Custom-Token", "  Spaced  "}, nil),
			}
		})},
		{"function_unknown_lowercased", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{ltRestriction(ltKindFunction, []string{"Search", "Display"}, nil)}
		})},
		{"three_axes_at_once", ltEnumerated(ltPerUnitPricing("tokens"), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{
				ltRestriction(ltKindFunction, []string{"TDM"}, []string{"Scrape"}),
				ltRestriction(ltKindGeography, []string{"gb", "eea"}, nil),
				ltRestriction(ltKindOther, []string{"Left-Alone"}, nil),
			}
			x.Quotas = []*forav1.Quota{{Metric: "tokens", Limit: 10, Window: forav1.QuotaWindow_QUOTA_WINDOW_DAILY}}
			x.Scopes = []string{"Subscription:Premium"}
		})},
		{"restriction_without_tokens", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{ltRestriction(ltKindFunction, nil, nil)}
		})},
		{"non_ascii_untouched", ltEnumerated(ltFreePricing(), func(x *forav1.LicenseTerm) {
			x.Restrictions = []*forav1.Restriction{ltRestriction(ltKindFunction, []string{"KEEP", " tdm"}, nil)}
		})},
		{"empty_term", &forav1.LicenseTerm{}},
	}
	out := make([]ltNormalizeVector, 0, len(cases))
	for _, c := range cases {
		input := ltProtoJSON(t, c.term)
		once, ok := proto.Clone(c.term).(*forav1.LicenseTerm)
		if !ok {
			t.Fatalf("%s: clone", c.name)
		}
		NormalizeLicenseTerm(once) // REAL face
		twice, ok := proto.Clone(once).(*forav1.LicenseTerm)
		if !ok {
			t.Fatalf("%s: clone", c.name)
		}
		NormalizeLicenseTerm(twice)
		if !proto.Equal(once, twice) {
			t.Fatalf("%s: NormalizeLicenseTerm is not idempotent", c.name)
		}
		out = append(
			out,
			ltNormalizeVector{Name: c.name, Term: input, Normalized: ltProtoJSON(t, once), Outcome: vectorio.Accepted},
		)
	}
	return out
}

// buildLTKnownVectors emits the KnownRestrictionToken corpus.
func buildLTKnownVectors() []ltKnownVector {
	cases := []struct {
		name  string
		kind  forav1.RestrictionKind
		token string
	}{
		{"function_registered", ltKindFunction, "ai-train"},
		{"function_registered_second", ltKindFunction, "ai-input"},
		{"function_unknown", ltKindFunction, "ai-foo"},
		{"function_alias_is_not_registered", ltKindFunction, "tdm"},
		{"function_uppercase_not_registered", ltKindFunction, "AI-TRAIN"},
		{"geography_iso_alpha2", ltKindGeography, "US"},
		{"geography_iso_alpha2_any_two_letters", ltKindGeography, "ZZ"},
		{"geography_special_wildcard", ltKindGeography, "*"},
		{"geography_special_eea", ltKindGeography, "EEA"},
		{"geography_lowercase", ltKindGeography, "us"},
		{"geography_three_letters", ltKindGeography, "USA"},
		{"geography_non_ascii_two_letters", ltKindGeography, "ÉE"},
		{"user_type_registered", ltKindUserType, "commercial_entity"},
		{"user_type_unknown", ltKindUserType, "robots"},
		{"user_type_alias_is_not_registered", ltKindUserType, "business"},
		{"other_never_known", ltKindOther, "ai-train"},
		{"unspecified_never_known", ltKindUnspecified, "ai-train"},
		{"empty_not_known", ltKindFunction, ""},
	}
	out := make([]ltKnownVector, 0, len(cases))
	for _, c := range cases {
		out = append(out, ltKnownVector{
			Name:    c.name,
			Kind:    c.kind.String(),
			Token:   c.token,
			Known:   KnownRestrictionToken(c.kind, c.token), // REAL face
			Outcome: vectorio.Accepted,
		})
	}
	return out
}
