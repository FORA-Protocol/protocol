package helpers

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const licenseTermVectorsPath = "testdata/licenseterm-vectors.json"

// ltFoldVector is one CanonicalRestrictionToken case. kind is the enum NAME, the
// form the JSON clients see on the wire.
type ltFoldVector struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Token     string `json:"token"`
	Canonical string `json:"canonical"`
	// Outcome is always "accepted": the operation refuses no row of this list.
	Outcome string `json:"outcome"`
}

// ltNormalizeVector is one NormalizeLicenseTerm case: a term as proto-JSON and the
// same term after normalisation. Applying the face twice must give the second
// form again (idempotency), which the emitter asserts before it records.
type ltNormalizeVector struct {
	Name       string          `json:"name"`
	Term       json.RawMessage `json:"term"`
	Normalized json.RawMessage `json:"normalized"`
	// Outcome is always "accepted": the operation refuses no row of this list.
	Outcome string `json:"outcome"`
}

// ltKnownVector is one KnownRestrictionToken case.
type ltKnownVector struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Token string `json:"token"`
	Known bool   `json:"known"`
	// Outcome is always "accepted": the operation refuses no row of this list.
	Outcome string `json:"outcome"`
}

// ltFinding is a violation or a warning as the three SDKs report it: the rule
// id, the snake_case path relative to the checked message, the offending token
// where the rule is about one, and the message — the exact string the Exchange
// puts on the wire for a warning.
type ltFinding struct {
	Rule    string `json:"rule"`
	Path    string `json:"path"`
	Token   string `json:"token"`
	Message string `json:"message"`
}

// ltValidateVector is one ValidateLicenseTerm case.
//
// Its term is canonical wherever the case is ACCEPTED, because every check but one
// reads it that way. The disjointness rejections are the exception and carry the term
// as a publisher authored it — an alias beside its registered form, or two spellings
// differing in case — because that check folds what it compares and exists precisely
// to catch what the fold produces. A case that is accepted must stay canonical: read
// as written, a bare alias earns a warning that the fold takes away, and this list
// would then record a warning no Exchange sends. Such a case belongs in the entry
// list, where a copy is folded first.

type ltValidateVector struct {
	Name string          `json:"name"`
	Term json.RawMessage `json:"term"`
	// Outcome is "accepted", or "refused:rule_violation" when the term carries a violation.
	Outcome string `json:"outcome"`
	// Finding is the violation that refusal found, null on an accepted term.
	Finding  *ltFinding  `json:"finding"`
	Warnings []ltFinding `json:"warnings"`
}

// ltEntryVector is one ValidateResourceEntry case. Its three violation columns are
// compared at three different strengths, because the three languages agree at three
// different strengths — recording more than they can agree on would pin an accident,
// and recording less hides a real divergence:
//
//   - structural_violation is a BOOLEAN, and only for FIELD-LEVEL wire violations. Their ids
//     are language-local by construction (Go reports protovalidate's, TypeScript
//     Zod's issue codes, Python Pydantic's error types) so no id can be compared.
//     This is the same bargain conformance/corpus/cases.json strikes, and it is
//     paid for the same way: coverage comes from ONE CASE PER RULE, not from a
//     richer assertion, which is why every wire case below isolates one violation.
//   - cross_field_rules are compared as IDS. Message-level CEL ids are authored in
//     the proto and all three ports emit those exact strings, so a port that fires
//     the wrong refinement — or, more importantly, fails to walk to a message at all
//     — is caught here rather than passing on a boolean that stays true anyway.
//   - term_rules are compared as WHOLE FINDINGS. The ingest tier is SDK-owned code
//     in all three languages, so its id, path, token and message are all pinned; the
//     wire strings it produces are what an Exchange puts in warnings[].
//
// warnings are the accepted terms' warnings with entry-relative paths, whole.
type ltEntryVector struct {
	Name  string          `json:"name"`
	Entry json.RawMessage `json:"entry"`
	// Outcome is "accepted", or "refused:rule_violation" when the entry carries a violation.
	Outcome string `json:"outcome"`
	// StructuralViolation is whether a field-level wire violation refused the entry.
	StructuralViolation bool        `json:"structural_violation"`
	CrossFieldRules     []string    `json:"cross_field_rules"`
	TermRules           []ltFinding `json:"term_rules"`
	Warnings            []ltFinding `json:"warnings"`
}

// ltIngestRejectRuleIDs is the set of rule ids ValidateLicenseTerm can return as a
// VIOLATION. It is the one authored copy of that classification: the emitter uses it
// to sort an entry's violations into columns, and the three replays derive the same
// set from the corpus this emitter writes, so a new ingest-tier reject is registered
// here and nowhere else.
//
// It cannot be derived on this side — the emitter produces the corpus the others read.
var ltIngestRejectRuleIDs = map[string]bool{
	RulePricingUnitRegistered:        true,
	RuleQuotaMetricRegistered:        true,
	RuleRestrictionCanonicalDisjoint: true,
}

var ltVectorJSON = protojson.MarshalOptions{UseProtoNames: true}

func ltProtoJSON(t *testing.T, m proto.Message) json.RawMessage {
	t.Helper()
	return ltStableJSON(t, ltVectorJSON, m)
}

// ltWireJSON renders an entry the way an Exchange's own codec does. It is the
// same message as ltProtoJSON's, spelled the way it actually arrives:
// EmitUnpopulated writes an unset message field as a null and an unset scalar as
// its zero, where the compact rendering omits both. The verdict recorded beside
// it is the oracle's verdict on the MESSAGE, so a port that reads one spelling
// differently from the other is what the case catches — the two are one entry.
func ltWireJSON(t *testing.T, m proto.Message) json.RawMessage {
	t.Helper()
	return ltStableJSON(t, wireEmitJSONOptions, m)
}

func ltStableJSON(t *testing.T, opts protojson.MarshalOptions, m proto.Message) json.RawMessage {
	t.Helper()
	b, err := opts.Marshal(m)
	if err != nil {
		t.Fatalf("marshal %T: %v", m, err)
	}
	// Re-encode through encoding/json so the committed bytes carry the corpus
	// writer's own formatting rather than protojson's deliberately unstable one.
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("re-decode %T: %v", m, err)
	}
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("re-encode %T: %v", m, err)
	}
	return out
}

func ltFindingOf(rule, path, token, message string) ltFinding {
	return ltFinding{Rule: rule, Path: path, Token: token, Message: message}
}

func ltWarningsOf(ws []RuleWarning) []ltFinding {
	out := make([]ltFinding, 0, len(ws))
	for _, w := range ws {
		out = append(out, ltFindingOf(w.Rule, w.Path, w.Token, w.Message))
	}
	return out
}

const (
	ltKindFunction    = forav1.RestrictionKind_RESTRICTION_KIND_FUNCTION
	ltKindGeography   = forav1.RestrictionKind_RESTRICTION_KIND_GEOGRAPHY
	ltKindUserType    = forav1.RestrictionKind_RESTRICTION_KIND_USER_TYPE
	ltKindOther       = forav1.RestrictionKind_RESTRICTION_KIND_OTHER
	ltKindUnspecified = forav1.RestrictionKind_RESTRICTION_KIND_UNSPECIFIED
)

// ltSortedAliases returns an axis's alias spellings in a fixed order, so the
// derived case list is stable across runs — Go randomises map iteration and the
// corpus is compared byte for byte.
func ltSortedAliases(aliases map[string]string) []string {
	out := make([]string, 0, len(aliases))
	for alias := range aliases {
		out = append(out, alias)
	}
	sort.Strings(out)
	return out
}

// ltCaseToken renders a token as a case-name segment. Only the hyphen needs
// folding: every registered spelling is otherwise lowercase alphanumerics and
// underscores, which the vocabulary generator enforces.
func ltCaseToken(token string) string { return strings.ReplaceAll(token, "-", "_") }

func ltRestriction(kind forav1.RestrictionKind, permitted, prohibited []string) *forav1.Restriction {
	return &forav1.Restriction{Kind: kind, Permitted: permitted, Prohibited: prohibited}
}

func ltPerUnitPricing(unit string) *forav1.Pricing {
	return &forav1.Pricing{
		Model:    forav1.PricingModel_PRICING_MODEL_PER_UNIT,
		Rate:     "0.07",
		Currency: "USD",
		Unit:     proto.String(unit),
	}
}

func ltFreePricing() *forav1.Pricing {
	return &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "0"}
}

func ltEnumerated(pricing *forav1.Pricing, mutate func(t *forav1.LicenseTerm)) *forav1.LicenseTerm {
	t := &forav1.LicenseTerm{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED, Pricing: pricing}
	if mutate != nil {
		mutate(t)
	}
	return t
}

// ltRender spells a resource entry into the corpus.
type ltRender func(*testing.T, proto.Message) json.RawMessage

func ltRepeatHex(n int) string {
	const hexdigits = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = hexdigits[i%len(hexdigits)]
	}
	return string(b)
}
