package helpers

// Registration-schema golden-vector emitter.
//
// A published data_schema is read by two parties that must agree — the Exchange
// enforcing it and a client pre-checking against it — and soon by three languages.
// This emitter is the oracle for that agreement: every recorded verdict is DERIVED
// by calling the REAL Go face, never hand-typed, exactly as gen_audience_vectors_test.go
// derives its verdicts and gen_util_vectors_test.go its canonical money strings.
//
// Each case still carries the verdict its AUTHOR intended, and the emitter refuses
// to write a file where the real face disagrees with that intent. Without it a face
// that started answering the opposite would happily emit a corpus asserting the
// opposite, and every port would be dragged along.
//
// What the corpus pins on the failure side is the (pointer, keyword) SET, never the
// prose. RegistrationFieldError.error is documented as validator-defined and
// non-authoritative, so pinning its wording would fail a port for a difference the
// contract explicitly permits; the failed keyword, by contrast, is the same word in
// every JSON Schema library. The prose is held to a different standard instead — it
// must never carry the submitted value — and that is a behavioural test, not a
// vector, because it is a property of every possible payload rather than of these.
//
// The caps are recorded in the document beside the cases, deliberately: they are the
// numbers the proto's data_schema comment states, and a guard in the conformance
// tier reads them from here as data — the conformance package cannot import sdk/go,
// so a committed file is the only channel between the two tiers.
//
// Like TestGenerateVectors this test only compares: a mismatch leaves a .got file beside
// the stale corpus (vectorio.Require). It is TEST INFRASTRUCTURE, not the code under test.

import (
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestGenerateRegSchemaVectors emits the registration-schema golden corpus. It only
// compares; a mismatch leaves a .got file beside the corpus (vectorio.Check).
func TestGenerateRegSchemaVectors(t *testing.T) {
	doc := map[string]any{
		"dialect":                  RegistrationSchemaDialect,
		"max_schema_bytes":         MaxRegistrationSchemaBytes,
		"max_schema_depth":         MaxRegistrationSchemaDepth,
		"max_schema_evaluations":   MaxRegistrationSchemaEvaluations,
		"max_schema_ref_hops":      MaxRegistrationSchemaRefHops,
		"max_field_errors":         MaxRegistrationFieldErrors,
		"max_field_error_path_len": MaxRegistrationFieldErrorPathLen,
		"max_field_error_text_len": MaxRegistrationFieldErrorTextLen,
		// The alphabet as DATA, not as a sentence a guard restates. The conformance
		// tier compares these against the contract's own wording, and a rule stated
		// only in prose on both sides is one nothing compares: dropping an escape from
		// all three SDKs used to leave every gate green.
		"max_registration_data_bytes":   MaxRegistrationDataBytes,
		"max_registration_data_members": MaxRegistrationDataMembers,
		"max_registration_data_depth":   MaxRegistrationDataDepth,
		"registration_data_verdicts":    regDataVerdictVocabulary(),
		"portable_pattern_escapes":      portablePatternEscapes(),
		"max_pattern_repeat":            maxPortableRepeat,
		"verdicts":                      schemaVerdictVocabulary(),
		"compile":                       buildRegSchemaCompileVectors(t),
		"validate":                      buildRegSchemaValidateVectors(t),
		"pattern":                       buildRegSchemaPatternVectors(t),
		"match":                         buildRegSchemaMatchVectors(t),
		"registration_data":             buildRegDataVectors(t),
	}
	path := filepath.Join("testdata", "registration-schema-vectors.json")
	vectorio.Require(t, path, doc)
}
