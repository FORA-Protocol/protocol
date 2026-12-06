package helpers

// ErrorDetail cross-language golden-vector emitter (reference-implementation ADR-019 error contract).
//
// The reference-implementation ADR-019 failure envelope — ErrorDetail{Domain, Message, Metadata, typed
// reason oneof} — was, until this corpus, built AND read ONLY in sdk/go. The
// Python and TypeScript SDKs are the READ side of that contract: they
// consume Connect error envelopes that carry an ErrorDetail. With no shared
// corpus the wire mapping was unverified across languages — exactly the drift the
// shared-vector discipline exists to prevent.
//
// This emitter DERIVES every vector from the REAL Go faces (self-contained
// oracle), mirroring gen_util_vectors_test.go: the ErrorDetail is built via the
// helpers.*Detail builders (or a bare struct for the no-reason cases the wire also
// carries), its typed reason is read back through the REAL helpers.Reason
// accessor, and its wire form is the PINNED canonical proto-JSON (snake_case field
// names, enums as NAME strings, unpopulated omitted) — the same option set the
// signing payload uses (internal/canonicalsign) and the exact form the generated
// Pydantic/Zod ErrorDetail models parse. Deterministic protobuf BINARY is
// explicitly NOT a cross-language primitive (protobuf's own caveat), so the shared
// wire is proto-JSON, which any language reproduces without a binary codec.
//
// Each vector records a stable field projection (domain, message, metadata,
// reason_field, reason_enum) DERIVED from the real detail, plus wire_json (the
// canonical proto-JSON object). The Python + TS replays parse wire_json into their
// generated ErrorDetail model and assert the extracted projection matches — so a
// cross-language divergence in the ErrorDetail encoding fails at the replay
// boundary. The Go replay (errordetail_corpus_test.go) does the same via
// protojson + helpers.Reason.
//
// Like TestGenerateVectors this test only compares: a mismatch leaves a .got file beside
// the stale corpus (vectorio.Require). It is TEST INFRASTRUCTURE, not the code under test.

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// errorDetailVector is one ErrorDetail case: the field projection a reader MUST
// extract (domain, message, metadata, and the typed reason as its oneof json key
// + enum NAME), plus wire_json — the canonical proto-JSON object all three SDKs
// parse. metadata is null when the detail carries none; reason_field/reason_enum
// are "" when no typed reason is set.
type errorDetailVector struct {
	Name        string            `json:"name"`
	Domain      string            `json:"domain"`
	Message     string            `json:"message"`
	Metadata    map[string]string `json:"metadata"`
	ReasonField string            `json:"reason_field"`
	ReasonEnum  string            `json:"reason_enum"`
	// FieldErrors is the RegistrationFailure per-member detail, null on every
	// vector that carries none. It is projected separately from wire_json because
	// the construct-side replays feed it BACK to the builder (the one builder that
	// takes more than a reason), and the read-side replays assert a reader
	// extracts it — the same double duty metadata already does.
	FieldErrors []errorDetailFieldError `json:"field_errors"`
	WireJSON    any                     `json:"wire_json"`
	// Outcome is always "accepted": the operation refuses no row of this list.
	Outcome string `json:"outcome"`
}

// errorDetailFieldError is the projection of one RegistrationFieldError.
type errorDetailFieldError struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

// fieldErrorProjection reads the per-member detail back off d through the real
// getters, so the projection cannot drift from what the builder set. Returns nil
// when the detail carries none (every non-registration vector, and a registration
// refusal whose reason needs no member list).
func fieldErrorProjection(d *forav1.ErrorDetail) []errorDetailFieldError {
	fes := d.GetRegistrationFailure().GetFieldErrors()
	if len(fes) == 0 {
		return nil
	}
	out := make([]errorDetailFieldError, len(fes))
	for i, fe := range fes {
		out[i] = errorDetailFieldError{Path: fe.GetPath(), Error: fe.GetError()}
	}
	return out
}

// errorDetailJSONOptions is the PINNED proto-JSON option set the ErrorDetail wire
// form uses — identical to canonicalsign.JSONOptions: snake_case field names
// (UseProtoNames), enums as NAME strings (UseEnumNumbers=false), unpopulated
// omitted (EmitUnpopulated=false). This is the exact shape the generated
// Pydantic/Zod ErrorDetail models parse.
var errorDetailJSONOptions = protojson.MarshalOptions{
	UseProtoNames:   true,
	UseEnumNumbers:  false,
	EmitUnpopulated: false,
}

// reasonProjection reads the active typed reason from d via the REAL
// helpers.Reason accessor and returns its proto-JSON oneof key and enum NAME
// string. Returns ("", "") when no reason is set.
func reasonProjection(d *forav1.ErrorDetail) (field, enum string) {
	field, enum, err := vectorio.ReasonProjection(d, Reason(d))
	if err != nil {
		panic("reasonProjection: " + err.Error())
	}
	return field, enum
}

// wireOf renders d to the canonical proto-JSON object (the shared wire form). It
// decodes the protojson output into a generic value so the committed corpus is
// deterministic — encoding/json sorts object keys on re-marshal, and protojson's
// own output carries intentionally-unstable whitespace that must not leak into the
// golden file.
func wireOf(t *testing.T, d *forav1.ErrorDetail) any {
	t.Helper()
	pj, err := errorDetailJSONOptions.Marshal(d)
	if err != nil {
		t.Fatalf("protojson marshal ErrorDetail: %v", err)
	}
	var v any
	if err := json.Unmarshal(pj, &v); err != nil {
		t.Fatalf("decode proto-JSON ErrorDetail: %v", err)
	}
	return v
}

// vectorFrom builds one vector from a REAL *forav1.ErrorDetail: the projection is
// read back through the real getters + helpers.Reason, and wire_json is the
// canonical proto-JSON. Nothing is hand-authored.
func vectorFrom(t *testing.T, name string, d *forav1.ErrorDetail) errorDetailVector {
	t.Helper()
	field, enum := reasonProjection(d)
	return errorDetailVector{
		Outcome:     vectorio.Accepted,
		Name:        name,
		Domain:      d.GetDomain(),
		Message:     d.GetMessage(),
		Metadata:    d.GetMetadata(), // nil when the detail carries none
		ReasonField: field,
		ReasonEnum:  enum,
		FieldErrors: fieldErrorProjection(d), // nil when the detail carries none
		WireJSON:    wireOf(t, d),
	}
}

type errorDetailCase struct {
	name string
	d    *forav1.ErrorDetail
}

// buildErrorDetailVectors emits the ErrorDetail corpus, covering: domain+message
// only; a single metadata pair; an explicitly-empty metadata map (proto3 omits it
// on the wire); multi-key metadata combined with a typed reason (the ordering case
// — a reader must extract the same key/value map regardless of encoding order); and
// all eight typed-reason families, each built via its REAL typed *Detail builder so
// the corpus proves the CONSTRUCT half in every language, not just the read half.
func buildErrorDetailVectors(t *testing.T) []errorDetailVector {
	t.Helper()
	cases := slices.Concat(
		plainErrorDetailCases(),
		denialErrorDetailCases(),
		registrationErrorDetailCases(),
		familyErrorDetailCases(),
		requestAuthErrorDetailCases(),
	)
	out := make([]errorDetailVector, 0, len(cases))
	for _, c := range cases {
		out = append(out, vectorFrom(t, c.name, c.d))
	}
	return out
}

// plainErrorDetailCases carry a domain, a message and metadata, with no typed reason.
func plainErrorDetailCases() []errorDetailCase {
	domainOnly := &forav1.ErrorDetail{
		Domain:  "fora.v1.ExchangeService",
		Message: "internal error",
	}

	withMetadata := &forav1.ErrorDetail{
		Domain:   "fora.v1.CatalogService",
		Message:  "quota exceeded",
		Metadata: map[string]string{"limit": "100"},
	}

	// An explicitly-set empty map: proto3 map semantics omit it on the wire, so
	// wire_json carries no "metadata" key and a reader extracts an empty/absent map.
	emptyMetadata := &forav1.ErrorDetail{
		Domain:   "fora.v1.ExchangeService",
		Message:  "no metadata here",
		Metadata: map[string]string{},
	}
	return []errorDetailCase{
		{"domain_message_only", domainOnly},
		{"with_single_metadata", withMetadata},
		{"empty_metadata_omitted", emptyMetadata},
	}
}

// denialErrorDetailCases are denials, a retrieval refusal, and metadata beside a reason.
func denialErrorDetailCases() []errorDetailCase {
	denial := TransactionDenialDetail(
		"fora.v1.ExchangeService", "balance too low",
		forav1.DenialReason_DENIAL_REASON_INSUFFICIENT_BALANCE)

	// The register-first half of the denial split. It would otherwise reach no
	// cross-language case at all: the corpus generator auto-fills the FIRST
	// allowed enum value, so it lands on ACCOUNT_INACTIVE and never on this one,
	// and a client that never learned to decode the new reason would stay green.
	// The vector deliberately carries the reason ALONE. TransactionDenial.exchange
	// is already covered cross-language by the field corpus, and this family's
	// sub-fields stay caller-set — feeding one back through the builder here would
	// assert a construction the builder does not perform.
	denialNotRegistered := TransactionDenialDetail(
		"fora.v1.ExchangeService", "no account at this Exchange — call Register first",
		forav1.DenialReason_DENIAL_REASON_ACCOUNT_NOT_REGISTERED)

	retrievalAuth := RetrievalAuthFailureDetail(
		"fora.v1.Edge", "signed URL expired",
		forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_URL_EXPIRED)

	// Multi-key metadata + a typed reason together: the keys are authored
	// out of sorted order to make the ordering case meaningful.
	multiKey := TransactionDenialDetail(
		"fora.v1.ExchangeService", "rate limited",
		forav1.DenialReason_DENIAL_REASON_RATE_LIMITED)
	multiKey.Metadata = map[string]string{"zeta": "3", "alpha": "1", "mid": "2"}
	return []errorDetailCase{
		{"transaction_denial_reason", denial},
		{"transaction_denial_account_not_registered", denialNotRegistered},
		{"retrieval_auth_failure_reason", retrievalAuth},
		{"multi_key_metadata_with_reason", multiKey},
	}
}

// registrationErrorDetailCases are the catalog and registration refusals.
func registrationErrorDetailCases() []errorDetailCase {
	// The remaining six reason families, each built via its REAL typed *Detail
	// builder so the corpus exercises the construct half of all eight families
	// (transaction_denial + retrieval_auth_failure above complete the set).
	catalogRejection := CatalogRejectionDetail(
		"fora.v1.CatalogService", "not your tenant",
		forav1.CatalogRejectionReason_CATALOG_REJECTION_REASON_TENANT_MISMATCH)

	registrationFailure := RegistrationFailureDetail(
		"fora.v1.ExchangeService", "domain not verified",
		forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_DOMAIN_NOT_VERIFIED)

	// The schema-enforcement refusal: the one detail that carries per-member
	// context, so it is the only vector proving a builder emits more than the
	// reason enum. Both member shapes are present — a pointer INTO the payload,
	// and the empty root pointer for a whole-object failure (oneOf, minProperties)
	// that belongs to no single member, which is the boundary a client most
	// plausibly gets wrong by treating "" as unset.
	registrationInvalidData := RegistrationFailureDetail(
		"fora.v1.ExchangeService", "registration_data does not match the published data_schema",
		forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA,
		&forav1.RegistrationFieldError{Path: "/vat_id", Error: "must match ^[A-Z]{2}[0-9]+$"},
		&forav1.RegistrationFieldError{Path: "", Error: "matched 2 branches of oneOf, exactly 1 required"},
	)

	// The stale-terms refusal. It shares the registration_failure block with the
	// case above but carries NO field_errors — the list is scoped to
	// INVALID_REGISTRATION_DATA, and every other reason leaves it empty. Without
	// this vector the reason would reach no cross-language case at all, so a
	// client that never learned to decode it would stay green: the same gap the
	// field-errors vector was added to close for its own branch.
	registrationStaleTerms := RegistrationFailureDetail(
		"fora.v1.ExchangeService", "terms_digest does not match the currently published terms",
		forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_TERMS_DIGEST_STALE,
	)
	return []errorDetailCase{
		{"catalog_rejection_reason", catalogRejection},
		{"registration_failure_reason", registrationFailure},
		{"registration_failure_field_errors", registrationInvalidData},
		{"registration_failure_terms_digest_stale", registrationStaleTerms},
	}
}

// familyErrorDetailCases are the dispute, domain-verification and usage-report refusals.
func familyErrorDetailCases() []errorDetailCase {
	disputeFailure := DisputeFailureDetail(
		"fora.v1.ExchangeService", "no such transaction",
		forav1.DisputeFailureReason_DISPUTE_FAILURE_REASON_TRANSACTION_NOT_FOUND)

	domainVerificationFailure := DomainVerificationFailureDetail(
		"fora.v1.ExchangeService", "challenge mismatch",
		forav1.DomainVerificationFailureReason_DOMAIN_VERIFICATION_FAILURE_REASON_CHALLENGE_MISMATCH)

	usageReportRejection := UsageReportRejectionDetail(
		"fora.v1.ExchangeService", "duplicate report",
		forav1.UsageReportRejectionReason_USAGE_REPORT_REJECTION_REASON_DUPLICATE)
	return []errorDetailCase{
		{"dispute_failure_reason", disputeFailure},
		{"domain_verification_failure_reason", domainVerificationFailure},
		{"usage_report_rejection_reason", usageReportRejection},
	}
}

// requestAuthErrorDetailCases are the request-signature refusals.
func requestAuthErrorDetailCases() []errorDetailCase {
	// The request-signature refusal: one vector per reason, because the three
	// values are the whole vocabulary and each asks the caller for a different
	// remedy. A reader that decodes only the first would stay green on a corpus
	// carrying one, and the message is left as a verifier writes it so the
	// replays prove a reader takes the reason from the typed block, not the text.
	requestAuthMissing := RequestAuthFailureDetail(
		"fora.v1.ExchangeService", "helpers: missing Signature-Input header",
		forav1.RequestAuthFailureReason_REQUEST_AUTH_FAILURE_REASON_SIGNATURE_MISSING)

	requestAuthInvalid := RequestAuthFailureDetail(
		"fora.v1.ExchangeService", "helpers: required covered component missing: @target-uri",
		forav1.RequestAuthFailureReason_REQUEST_AUTH_FAILURE_REASON_SIGNATURE_INVALID)

	requestAuthStale := RequestAuthFailureDetail(
		"fora.v1.ExchangeService", "helpers: signature expired",
		forav1.RequestAuthFailureReason_REQUEST_AUTH_FAILURE_REASON_SIGNATURE_STALE)
	return []errorDetailCase{
		{"request_auth_failure_signature_missing", requestAuthMissing},
		{"request_auth_failure_signature_invalid", requestAuthInvalid},
		{"request_auth_failure_signature_stale", requestAuthStale},
	}
}

// TestGenerateErrorDetailVectors emits the ErrorDetail golden corpus. It only compares (it
// asserts the committed file is byte-identical to a fresh emit); a mismatch leaves a .got
// file beside the corpus (vectorio.Check).
func TestGenerateErrorDetailVectors(t *testing.T) {
	doc := map[string]any{
		"canonicalization": "proto-json-snake",
		"vectors":          buildErrorDetailVectors(t),
	}
	path := filepath.Join("testdata", "error-detail-vectors.json")
	vectorio.Require(t, path, doc)
}
