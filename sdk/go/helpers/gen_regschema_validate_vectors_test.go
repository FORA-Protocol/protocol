package helpers

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// registrationShapeSchema is the registration schema most validate cases are checked
// against.
const registrationShapeSchema = `{"type":"object","required":["legal_name","vat_id"],` +
	`"properties":{"legal_name":{"type":"string","minLength":1},` +
	`"vat_id":{"type":"string","pattern":"^[A-Z]{2}[0-9]+$"},` +
	`"address":{"type":"object","required":["postal_code"],` +
	`"properties":{"postal_code":{"type":"string","minLength":4}}}}}`

type regValidateCase struct {
	name         string
	schema       string
	data         map[string]any
	wantPaths    []string
	wantKeywords []string
}

// buildRegSchemaValidateVectors enumerates what a refusal has to SAY. The pointer
// shape is the contract's (RFC 6901, relative to registration_data, empty for the
// whole object), and the ordering and the cap are pinned here because three
// validators walk a failing document in three different orders.
func buildRegSchemaValidateVectors(t *testing.T) []validateVector {
	t.Helper()

	cases := slices.Concat(
		memberValidateCases(),
		patternPropertiesValidateCases(),
		compositeValidateCases(),
		pointerAndAnnotationValidateCases(),
	)

	out := make([]validateVector, 0, len(cases)+1)
	for _, c := range cases {
		sch, v := CompileRegistrationSchema([]byte(c.schema))
		if v != SchemaAccepted {
			t.Fatalf("validate vector %s: its schema does not compile (%s)", c.name, v)
		}
		paths, keywords := oracleViolations(sch, c.data)
		assertStringsEqual(t, c.name, "paths", paths, c.wantPaths)
		assertStringsEqual(t, c.name, "keywords", keywords, c.wantKeywords)
		out = append(out, validateVector{
			Name: c.name, Schema: c.schema, Data: c.data,
			Outcome: vectorio.OutcomeOf(t, "registration-schema.validate#"+c.name, sch.Check(c.data), RefusalReason),
			Paths:   paths, Keywords: keywords,
		})
	}
	out = append(out, buildTruncationVector(t), buildAstralPointerVector(t))
	return out
}

// memberValidateCases are failures of one member or of the whole object.
func memberValidateCases() []regValidateCase {
	return []regValidateCase{
		{
			name:   "a_conforming_payload",
			schema: registrationShapeSchema,
			data:   map[string]any{"legal_name": "Thistlecomb GmbH", "vat_id": "DE12345"},
		},
		{
			// A missing member is reported at the OBJECT that requires it, not at the
			// member that is not there — there is no pointer to something absent.
			name:         "a_missing_required_member",
			schema:       registrationShapeSchema,
			data:         map[string]any{"legal_name": "Thistlecomb GmbH"},
			wantPaths:    []string{""},
			wantKeywords: []string{"required"},
		},
		{
			name:         "a_member_of_the_wrong_type",
			schema:       registrationShapeSchema,
			data:         map[string]any{"legal_name": "Thistlecomb GmbH", "vat_id": 42.0},
			wantPaths:    []string{"/vat_id"},
			wantKeywords: []string{"type"},
		},
		{
			name:         "a_member_failing_its_pattern",
			schema:       registrationShapeSchema,
			data:         map[string]any{"legal_name": "Thistlecomb GmbH", "vat_id": "not-a-vat"},
			wantPaths:    []string{"/vat_id"},
			wantKeywords: []string{"pattern"},
		},
		{
			// The nested pointer the field comment gives as its own example.
			name:   "a_nested_member",
			schema: registrationShapeSchema,
			data: map[string]any{
				"legal_name": "Thistlecomb GmbH",
				"vat_id":     "DE12345",
				"address":    map[string]any{"postal_code": "1"},
			},
			wantPaths:    []string{"/address/postal_code"},
			wantKeywords: []string{"minLength"},
		},
		{
			name:         "a_nested_missing_member",
			schema:       registrationShapeSchema,
			data:         map[string]any{"legal_name": "Thistlecomb GmbH", "vat_id": "DE12345", "address": map[string]any{}},
			wantPaths:    []string{"/address"},
			wantKeywords: []string{"required"},
		},
		{
			// Two failures at once, which is what pins the ORDER: sorted by pointer,
			// so /legal_name precedes /vat_id no matter which the validator saw first.
			name:         "two_members_failing_at_once",
			schema:       registrationShapeSchema,
			data:         map[string]any{"legal_name": "", "vat_id": "nope"},
			wantPaths:    []string{"/legal_name", "/vat_id"},
			wantKeywords: []string{"minLength", "pattern"},
		},
		{
			// A whole-object failure belonging to no single member: the empty pointer.
			name:         "a_whole_object_failure",
			schema:       `{"type":"object","minProperties":2}`,
			data:         map[string]any{"legal_name": "Thistlecomb GmbH"},
			wantPaths:    []string{""},
			wantKeywords: []string{"minProperties"},
		},
	}
}

// patternPropertiesValidateCases pin the patternProperties route.
func patternPropertiesValidateCases() []regValidateCase {
	return []regValidateCase{
		{
			// patternProperties states its regexes as KEYS, so a port that corrects
			// matching by overriding the `pattern` KEYWORD does not reach them. The
			// match dimension cannot catch this — it drives patterns directly — so the
			// route is pinned here instead. A non-ASCII digit must fail the key test in
			// every port, leaving the member unmatched and additionalProperties to
			// refuse it.
			name:         "a_pattern_properties_key_against_a_non_ascii_digit",
			schema:       `{"type":"object","patternProperties":{"^\\d+$":{"type":"string"}},"additionalProperties":false}`,
			data:         map[string]any{"١٢٣": "x"},
			wantPaths:    []string{""},
			wantKeywords: []string{"additionalProperties"},
		},
		{
			// The same route, against the trailing-newline divergence rather than the
			// character-class one.
			name:         "a_pattern_properties_key_against_a_trailing_newline",
			schema:       `{"type":"object","patternProperties":{"^a$":{"type":"string"}},"additionalProperties":false}`,
			data:         map[string]any{"a\n": "x"},
			wantPaths:    []string{""},
			wantKeywords: []string{"additionalProperties"},
		},
		{
			// A key the pattern DOES match, so the vector above is pinning a refusal
			// rather than a schema nothing can satisfy.
			name:         "a_pattern_properties_key_that_matches",
			schema:       `{"type":"object","patternProperties":{"^\\d+$":{"type":"string"}},"additionalProperties":false}`,
			data:         map[string]any{"123": 7},
			wantPaths:    []string{"/123"},
			wantKeywords: []string{"type"},
		},
	}
}

// compositeValidateCases are failures of composite keywords.
func compositeValidateCases() []regValidateCase {
	return []regValidateCase{
		{
			// Every branch of the composite is a $ref. A leaf filter keyed on schema
			// path nesting does not recognise the hop — the leaf reports under $defs,
			// not under the anyOf — and the composite's own failure survives as an
			// extra, less specific error beside the real one. Naming one of several
			// defined formats is an ordinary registration shape, so this is reachable.
			name: "a_composite_whose_branches_are_all_refs",
			schema: `{"type":"object","$defs":{"i":{"type":"integer"},"b":{"type":"boolean"}},` +
				`"properties":{"k":{"anyOf":[{"$ref":"#/$defs/i"},{"$ref":"#/$defs/b"}]}}}`,
			data:         map[string]any{"k": "x"},
			wantPaths:    []string{"/k"},
			wantKeywords: []string{"type"},
		},
		{
			// Both branches fail the same keyword at the same pointer, so the answer
			// is ONE entry: the report is the set of distinct constraints that failed,
			// not a list with one row per branch the validator happened to walk. The
			// three libraries surface a different number of rows here, and this case
			// is where a port that passed them through unfiltered goes red.
			name:         "a_oneOf_where_every_branch_failed_the_same_way",
			schema:       `{"type":"object","oneOf":[{"required":["vat_id"]},{"required":["tax_id"]}]}`,
			data:         map[string]any{"legal_name": "Thistlecomb GmbH"},
			wantPaths:    []string{""},
			wantKeywords: []string{"required"},
		},
		{
			// The same composite, failing DIFFERENTLY per branch, so the two entries
			// are genuinely distinct and both survive.
			name:         "a_oneOf_whose_branches_failed_differently",
			schema:       `{"type":"object","oneOf":[{"required":["vat_id"]},{"minProperties":3}]}`,
			data:         map[string]any{"legal_name": "Thistlecomb GmbH"},
			wantPaths:    []string{"", ""},
			wantKeywords: []string{"minProperties", "required"},
		},
	}
}

// pointerAndAnnotationValidateCases cover pointer escaping, annotations and the empty
// payload.
func pointerAndAnnotationValidateCases() []regValidateCase {
	return []regValidateCase{
		{
			name:         "an_unknown_member_where_none_are_allowed",
			schema:       `{"type":"object","properties":{"vat_id":{"type":"string"}},"additionalProperties":false}`,
			data:         map[string]any{"vat_id": "DE1", "smuggled": "x"},
			wantPaths:    []string{""},
			wantKeywords: []string{"additionalProperties"},
		},
		{
			// A pointer token carrying the two characters RFC 6901 escapes. Without
			// this an implementation that concatenated tokens raw would agree with the
			// oracle everywhere else and name the wrong member here.
			name:         "a_member_whose_name_needs_pointer_escaping",
			schema:       `{"type":"object","properties":{"a/b~c":{"type":"string"}}}`,
			data:         map[string]any{"a/b~c": 1.0},
			wantPaths:    []string{"/a~1b~0c"},
			wantKeywords: []string{"type"},
		},
		{
			// format is an ANNOTATION, never an assertion: a value that is not an
			// email conforms to a schema that says format: email. The three libraries
			// default differently, so this case is the one that stops a port from
			// quietly turning assertion on.
			name:   "format_is_annotation_only",
			schema: `{"type":"object","properties":{"email":{"type":"string","format":"email"}}}`,
			data:   map[string]any{"email": "not-an-email"},
		},
		{
			// An empty payload against a schema demanding members: the check runs
			// rather than short-circuiting into "nothing to validate".
			name:         "an_empty_payload",
			schema:       registrationShapeSchema,
			data:         map[string]any{},
			wantPaths:    []string{""},
			wantKeywords: []string{"required"},
		},
	}
}

// buildTruncationVector states the cap on the failure list itself. It is built
// rather than written out because it needs more members than the cap allows, and a
// hand-typed 70-property schema would be unreadable and unmaintainable.
func buildTruncationVector(t *testing.T) validateVector {
	t.Helper()
	const members = MaxRegistrationFieldErrors + 6

	var props, req []string
	data := map[string]any{}
	for i := 0; i < members; i++ {
		name := "f" + pad2(i)
		props = append(props, `"`+name+`":{"type":"string"}`)
		req = append(req, `"`+name+`"`)
		// Every member present and every one the wrong type, so the payload produces
		// one failure per member and the list has to be cut.
		data[name] = float64(i)
	}
	schema := `{"type":"object","required":[` + strings.Join(
		req,
		",",
	) + `],"properties":{` + strings.Join(
		props,
		",",
	) + `}}`

	sch, v := CompileRegistrationSchema([]byte(schema))
	if v != SchemaAccepted {
		t.Fatalf("truncation vector: its schema does not compile (%s)", v)
	}
	paths, keywords := oracleViolations(sch, data)
	if len(paths) != MaxRegistrationFieldErrors {
		t.Fatalf("truncation vector: oracle returned %d entries, intended exactly %d",
			len(paths), MaxRegistrationFieldErrors)
	}
	// The SURVIVORS are the lexicographically first ones, which is the property that
	// makes the cut reproducible: any order-dependent implementation keeps a
	// different 64 and fails here.
	if paths[0] != "/f00" || paths[len(paths)-1] != "/f63" {
		t.Fatalf("truncation vector: oracle kept %s..%s, intended /f00../f63", paths[0], paths[len(paths)-1])
	}
	return validateVector{
		Name: "more_failures_than_the_wire_carries", Schema: schema, Data: data,
		Outcome: vectorio.OutcomeOf(
			t, "registration-schema.validate#more_failures_than_the_wire_carries", sch.Check(data), RefusalReason,
		),
		Paths: paths, Keywords: keywords,
	}
}

// buildAstralPointerVector pins the UNIT the pointer bound is counted in.
//
// protovalidate's string.max_len counts CHARACTERS, and the three languages reach for
// three different lengths: bytes in Go, code points in Python, UTF-16 code units in
// JavaScript. A member name of astral characters separates all three — 200 of them are
// 200 characters, 800 bytes and 400 code units — so a port measuring the wrong one
// either clamps a pointer the others leave whole, naming a DIFFERENT member, or cuts
// through a character and emits a string proto.Marshal rejects. Nothing in the corpus
// distinguished them until this case existed.
func buildAstralPointerVector(t *testing.T) validateVector {
	t.Helper()
	// Comfortably inside the 255-character bound and comfortably outside it in UTF-16
	// code units, which is the whole point of the case.
	name := strings.Repeat("😀", 200)
	schema := `{"type":"object","properties":{"` + name + `":{"type":"string"}}}`
	data := map[string]any{name: float64(1)}

	sch, v := CompileRegistrationSchema([]byte(schema))
	if v != SchemaAccepted {
		t.Fatalf("astral pointer vector: its schema does not compile (%s)", v)
	}
	paths, keywords := oracleViolations(sch, data)
	want := "/" + name
	if len(paths) != 1 || paths[0] != want {
		t.Fatalf("astral pointer vector: oracle returned %q, intended the whole pointer "+
			"(%d characters, under the %d-character bound)",
			paths, utf8.RuneCountInString(want), MaxRegistrationFieldErrorPathLen)
	}
	return validateVector{
		Name: "a_member_named_in_astral_characters", Schema: schema, Data: data,
		Outcome: vectorio.OutcomeOf(
			t, "registration-schema.validate#a_member_named_in_astral_characters", sch.Check(data), RefusalReason,
		),
		Paths: paths, Keywords: keywords,
	}
}
