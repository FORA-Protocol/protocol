package helpers

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
)

// realisticRegistrationSchema is a schema of the shape an Exchange publishes: required
// members, a pattern, and a nested object.
const realisticRegistrationSchema = `{"$schema":"` + RegistrationSchemaDialect +
	`","type":"object","required":["legal_name","vat_id"],` +
	`"properties":{"legal_name":{"type":"string","minLength":1},"vat_id":{"type":"string",` +
	`"pattern":"^[A-Z]{2}[0-9]+$"},"address":{"type":"object","properties":{"postal_code":{"type":"string"}}}},` +
	`"additionalProperties":false}`

// defaultNamedRemoteRefSchema is a schema whose definition is named default and carries
// a remote reference.
const defaultNamedRemoteRefSchema = `{"$defs":{"default":{"$ref":"https://evil.example/s.json"}},"type":"object",` +
	`"properties":{"v":{"$ref":"#/$defs/default"}}}`

// compileCase is one schema and the verdict it is meant to reach.
type compileCase struct {
	name   string
	schema string
	want   SchemaVerdict
}

// requireCompileVerdict fails t unless the oracle reached the verdict the case intends.
func requireCompileVerdict(t *testing.T, name string, got, want SchemaVerdict) {
	t.Helper()
	if got != want {
		t.Fatalf("compile vector %s: oracle verdict=%s, intended=%s", name, got, want)
	}
}

// buildRegSchemaCompileVectors enumerates what a published schema may and may not
// be. Every compile rule gets at least one acceptance and one refusal, and the
// caps get both sides of their boundary, so a port that implemented "> " as ">="
// fails here rather than in production.
func buildRegSchemaCompileVectors(t *testing.T) []compileVector {
	t.Helper()
	cases := slices.Concat(
		acceptedCompileCases(),
		dialectAndRefCompileCases(),
		capCompileCases(t),
		workCompileCases(),
		patternAndShapeCompileCases(),
		refChainCompileCases(),
		encodingCompileCases(),
	)

	out := make([]compileVector, 0, len(cases)+len(rawByteCompileCases))
	for _, c := range cases {
		_, got := CompileRegistrationSchema([]byte(c.schema))
		requireCompileVerdict(t, c.name, got, c.want)
		out = append(out, compileVector{Name: c.name, Schema: c.schema, Outcome: verdictOutcome(got.String())})
	}
	// The byte-valued cases, carried as base64 because they are not expressible as a
	// JSON string at all. The size cap and the encoding rule are both defined over
	// the bytes AS SERVED, so a corpus that could only state well-formed UTF-8 could
	// not state the rule that decides what well-formed means.
	for _, c := range rawByteCompileCases {
		_, got := CompileRegistrationSchema(c.raw)
		requireCompileVerdict(t, c.name, got, c.want)
		out = append(out, compileVector{
			Name:      c.name,
			SchemaB64: base64.StdEncoding.EncodeToString(c.raw),
			Outcome:   verdictOutcome(got.String()),
		})
	}
	return out
}

// acceptedCompileCases are the shapes an Exchange really publishes, with the traps
// a scan must not refuse.
func acceptedCompileCases() []compileCase {
	return []compileCase{
		// Accepted — the shapes an Exchange really publishes.
		{"minimal_object", `{"type":"object"}`, SchemaAccepted},
		{"declares_the_dialect", `{"$schema":"` + RegistrationSchemaDialect + `","type":"object"}`, SchemaAccepted},
		{
			"dialect_with_empty_fragment",
			`{"$schema":"` + RegistrationSchemaDialect + `#","type":"object"}`,
			SchemaAccepted,
		},
		{"omits_the_dialect", `{"type":"object","required":["vat_id"]}`, SchemaAccepted},
		{
			"realistic_registration_schema",
			realisticRegistrationSchema,
			SchemaAccepted,
		},

		// Accepted — references that stay inside the document, in both spellings.
		{
			"local_ref_by_pointer",
			`{"$defs":{"vat":{"type":"string"}},"type":"object","properties":{"vat_id":{"$ref":"#/$defs/vat"}}}`,
			SchemaAccepted,
		},
		{
			"local_ref_by_anchor",
			`{"$defs":{"vat":{"$anchor":"vat","type":"string"}},"type":"object","properties":{"vat_id":{"$ref":"#vat"}}}`,
			SchemaAccepted,
		},
		// A property literally NAMED "$ref". The scan must read it as a property name,
		// not as a reference, or a schema describing a payload with a "$ref" member
		// becomes unpublishable.
		{"a_property_named_ref", `{"type":"object","properties":{"$ref":{"type":"string"}}}`, SchemaAccepted},
		// The same trap one level further in: a const VALUE carrying a remote-looking
		// reference is data, and data is not resolved.
		{
			"a_const_carrying_a_ref_member",
			`{"type":"object","properties":{"vat_id":{"const":{"$ref":"https://evil.example/s.json"}}}}`,
			SchemaAccepted,
		},
		// And the dialect trap: an enumerated value that happens to name another draft
		// is a string the payload may equal, not a dialect declaration.
		{
			"an_enum_value_naming_another_draft",
			`{"type":"object","properties":{"vat_id":{"enum":["http://json-schema.org/draft-07/schema#"]}}}`,
			SchemaAccepted,
		},
	}
}

// dialectAndRefCompileCases are refused for the dialect they declare or a reference
// that leaves the document.
func dialectAndRefCompileCases() []compileCase {
	return []compileCase{
		// Refused — the dialect is pinned.
		{
			"draft_07_dialect",
			`{"$schema":"http://json-schema.org/draft-07/schema#","type":"object"}`,
			SchemaWrongDialect,
		},
		{
			"draft_2019_dialect",
			`{"$schema":"https://json-schema.org/draft/2019-09/schema","type":"object"}`,
			SchemaWrongDialect,
		},
		{"unknown_dialect", `{"$schema":"https://example.com/my-dialect","type":"object"}`, SchemaWrongDialect},
		// Nested, because a document may only declare a dialect at its root in
		// practice — and an implementation that checked only the root would miss this.
		{
			"nested_subschema_declares_another_dialect",
			`{"type":"object","properties":{"vat_id":{"$schema":"http://json-schema.org/draft-07/schema#","type":"string"}}}`,
			SchemaWrongDialect,
		},

		// Refused — the reference leaves the document. Each spelling is here because
		// each is a different way to write the same fetch.
		{"remote_ref_https", objectSchema(`{"$ref":"https://evil.example/schema.json"}`), SchemaRemoteRef},
		{"remote_ref_http", objectSchema(`{"$ref":"http://evil.example/schema.json"}`), SchemaRemoteRef},
		{"remote_ref_scheme_relative", objectSchema(`{"$ref":"//evil.example/schema.json"}`), SchemaRemoteRef},
		{"remote_ref_relative_path", objectSchema(`{"$ref":"other.json"}`), SchemaRemoteRef},
		{"remote_ref_absolute_path", objectSchema(`{"$ref":"/schemas/other.json"}`), SchemaRemoteRef},
		{"remote_ref_file_url", objectSchema(`{"$ref":"file:///etc/passwd"}`), SchemaRemoteRef},
		// A remote target reached through a fragment on ANOTHER document still leaves
		// this one — the "#" that makes a reference local has to be the FIRST byte.
		{
			"remote_ref_with_a_fragment",
			objectSchema(`{"$ref":"https://evil.example/s.json#/$defs/x"}`),
			SchemaRemoteRef,
		},
		{"remote_dynamic_ref", objectSchema(`{"$dynamicRef":"https://evil.example/s.json#x"}`), SchemaRemoteRef},
		{"remote_recursive_ref", objectSchema(`{"$recursiveRef":"https://evil.example/s.json"}`), SchemaRemoteRef},
		{
			"remote_ref_inside_defs",
			`{"$defs":{"vat":{"$ref":"https://evil.example/s.json"}},"type":"object"}`,
			SchemaRemoteRef,
		},
		// A property NAMED like a data keyword, carrying a remote reference in its
		// subschema. These pin the interaction between the two keyword sets: the child
		// of `properties` is a map of NAMES, so a member called "enum" or "const" is a
		// property whose subschema must still be scanned — not data to skip. Dropping
		// `properties` from the schema-map set makes the generic walk treat that map as
		// a schema, whose "enum" member it then skips as data, and the reference inside
		// is never seen. Nothing else in this corpus reaches that combination.
		{
			"a_property_named_enum_carrying_a_remote_ref",
			`{"type":"object","properties":{"enum":{"$ref":"https://evil.example/s.json"}}}`,
			SchemaRemoteRef,
		},
		{
			"a_property_named_const_carrying_a_remote_ref",
			`{"type":"object","properties":{"const":{"$ref":"https://evil.example/s.json"}}}`,
			SchemaRemoteRef,
		},
		{
			"a_definition_named_default_carrying_a_remote_ref",
			defaultNamedRemoteRefSchema,
			SchemaRemoteRef,
		},
	}
}

// capCompileCases are both sides of the size and depth caps.
func capCompileCases(t *testing.T) []compileCase {
	t.Helper()
	return []compileCase{
		// Refused — resource caps, stated as boundaries.
		{"exactly_at_the_size_cap", schemaOfBytes(t, MaxRegistrationSchemaBytes), SchemaAccepted},
		{"one_byte_over_the_size_cap", schemaOfBytes(t, MaxRegistrationSchemaBytes+1), SchemaTooLarge},
		{"exactly_at_the_depth_cap", nestedSchema(MaxRegistrationSchemaDepth), SchemaAccepted},
		{"one_level_over_the_depth_cap", nestedSchema(MaxRegistrationSchemaDepth + 1), SchemaTooDeep},
		// Deep enough to break a recursive-descent PARSER, not merely the cap. This
		// is the case that pins WHERE the depth check runs: a port that decoded first
		// and measured the decoded document afterwards agrees with the oracle on
		// every other case in this corpus and dies on this one — Python's json raises
		// RecursionError here, which is not the exception a malformed document
		// raises, so it escapes as a crash rather than arriving as a verdict.
		{"deep_enough_to_break_a_parser", nestedSchema(1000), SchemaTooDeep},
		// A brace inside a STRING is text, not a container. Without this a port whose
		// lexical depth counter ignored string literals would refuse a schema every
		// other implementation accepts — and the pattern below is exactly the kind of
		// value a real registration schema carries.
		{
			"braces_inside_a_string_are_not_containers",
			objectSchema(`{"type":"string","pattern":"^[{[]+$","description":"` + strings.Repeat("{", 40) + `"}`),
			SchemaAccepted,
		},
		// Deep DATA is bounded too: a const carrying a deeply nested value is as
		// expensive to parse as a deeply nested schema, and skipping the keyword scan
		// inside it must not mean skipping the depth count.
		{
			"deep_data_inside_a_const",
			`{"type":"object","properties":{"vat_id":{"const":` + strings.Repeat(
				"[",
				40,
			) + `1` + strings.Repeat(
				"]",
				40,
			) + `}}}`,
			SchemaTooDeep,
		},
	}
}

// workCompileCases bound the work of checking a payload.
func workCompileCases() []compileCase {
	return []compileCase{
		// Refused — the work of CHECKING a payload, which the caps above do not bound.
		// Each is small and shallow: the cost is in how the branches multiply.
		{"branch_product_just_over_the_cap", branchBlowupSchema(12), SchemaTooComplex},
		{"branch_product_far_over_the_cap", branchBlowupSchema(24), SchemaTooComplex},
		{"branch_product_under_the_cap", branchBlowupSchema(11), SchemaAccepted},
		// Reference topology. A cycle is legal JSON Schema and has no finite
		// evaluation cost; it is also what made two of the three ports abort instead
		// of answering, so it is refused rather than handed to a compiler.
		{"self_reference_at_the_root", `{"$ref":"#"}`, SchemaRefCycle},
		{
			"reference_cycle_through_defs",
			`{"$defs":{"a":{"$ref":"#/$defs/b"},"b":{"$ref":"#/$defs/a"}},"$ref":"#/$defs/a"}`,
			SchemaRefCycle,
		},
		{"self_reference_through_defs", `{"$defs":{"a":{"$ref":"#/$defs/a"}},"$ref":"#/$defs/a"}`, SchemaRefCycle},
		// A same-document reference that resolves to nothing. Left to the libraries
		// this was accepted by one and refused by two, and the one that accepted it
		// then threw on every payload.
		{"local_ref_to_a_missing_pointer", objectSchema(`{"$ref":"#/$defs/nope"}`), SchemaUncompilable},
		{"local_ref_to_a_missing_anchor", objectSchema(`{"$ref":"#nope"}`), SchemaUncompilable},
		// A definition that is declared and never referenced costs nothing, so a
		// document may carry a large library of them.
		{
			"unreferenced_defs_are_free",
			`{"$defs":{"big":` + branchBlowupSchema(24) + `},"type":"object"}`,
			SchemaAccepted,
		},
	}
}

// patternAndShapeCompileCases are patterns outside the shared alphabet and documents
// that are no schema.
func patternAndShapeCompileCases() []compileCase {
	return []compileCase{
		// Refused — a pattern outside the shared alphabet.
		{"pattern_with_lookahead", objectSchema(`{"type":"string","pattern":"^(?=.*[0-9]).+$"}`), SchemaUnsafePattern},
		{"pattern_with_backreference", objectSchema(`{"type":"string","pattern":"^(a)\\1$"}`), SchemaUnsafePattern},
		{
			"pattern_properties_key_with_lookahead",
			`{"type":"object","patternProperties":{"^(?!x).*$":{"type":"string"}}}`,
			SchemaUnsafePattern,
		},
		{
			"property_names_pattern_with_lookbehind",
			`{"type":"object","propertyNames":{"pattern":"(?<=a)b"}}`,
			SchemaUnsafePattern,
		},
		// A POSIX class anywhere but the first position. Checking only the start of
		// the bracket expression let this through. The one fault is the "[:" inside
		// the bracket expression: the class closes at ":]", so no "]" is left over to
		// break the unmatched-"]" rule as well.
		{
			"pattern_with_a_posix_class_mid_bracket",
			objectSchema(`{"type":"string","pattern":"^[a[:alpha:]+$"}`),
			SchemaUnsafePattern,
		},
		// Nested quantifiers: catastrophic backtracking needs neither lookaround nor
		// backreferences, so excluding those does not cover it.
		{"pattern_with_nested_quantifiers", objectSchema(`{"type":"string","pattern":"^(a+)+$"}`), SchemaUnsafePattern},
		{
			"pattern_with_quantified_alternation",
			objectSchema(`{"type":"string","pattern":"^(a|a)*$"}`),
			SchemaUnsafePattern,
		},

		// Refused — not a schema at all.
		{"not_json", `{"type":`, SchemaMalformed},
		// No schema at all is the contract's ordinary case — an Exchange that
		// publishes none accepts registration_data uninspected — so it is its own
		// verdict rather than a refusal a caller has to special-case.
		{"empty_input", ``, SchemaNotPublished},
		{"whitespace_only", "  \n\t ", SchemaNotPublished},
		// A boolean IS a schema in 2020-12, but data_schema is a google.protobuf.Struct,
		// which carries a JSON OBJECT and nothing else — so a bare true/false cannot
		// reach this face over the wire at all, and admitting it would pin behaviour
		// for a document the contract cannot transport.
		{"boolean_true_schema", `true`, SchemaMalformed},
		{"boolean_false_schema", `false`, SchemaMalformed},
		{"json_array_at_the_top_level", `[{"type":"object"}]`, SchemaMalformed},
		{"json_string_at_the_top_level", `"a schema"`, SchemaMalformed},
		{"trailing_content_after_the_document", `{"type":"object"} {}`, SchemaMalformed},
		// Well-formed JSON, past every rule above, and still not a 2020-12 schema.
		{"type_names_a_type_that_does_not_exist", `{"type":"objekt"}`, SchemaUncompilable},
		{"required_is_not_a_list", `{"type":"object","required":"vat_id"}`, SchemaUncompilable},
	}
}

// refChainCompileCases are both sides of the reference-chain cap.
func refChainCompileCases() []compileCase {
	return []compileCase{
		// A FLAT reference chain: every definition is a sibling, so the document is three
		// containers deep and the lexical depth cap never sees it, while the walk that
		// follows references sees one link per definition. Ordinary JSON, well under the
		// size cap, and costing one evaluation per link — so neither of the other two
		// caps sees it either. It is bounded on its own axis because the libraries the
		// three SDKs hand an accepted schema to resolve such a chain RECURSIVELY, and one
		// of them exhausted its interpreter stack at 495 links, raising out of a face
		// documented as returning a verdict on a document every SDK had just accepted.
		//
		// flatRefChain(n) is n+1 hops: the document's own $ref, then one per definition.
		{"a_reference_chain_at_the_hop_cap", flatRefChain(MaxRegistrationSchemaRefHops - 1), SchemaAccepted},
		{"a_reference_chain_one_hop_over", flatRefChain(MaxRegistrationSchemaRefHops), SchemaRefChainTooLong},
		{"a_long_flat_reference_chain", flatRefChain(500), SchemaRefChainTooLong},

		// The same chain, entered in pieces. A count that watches only how far the walk
		// has come measures the walk rather than the document: a target counted once at a
		// low hop count answers every later arrival with what it already knows, so a
		// chain reached through seeds spaced under the cap passes every segment and the
		// whole is never measured. The chain here is 150 links against a cap of 100.
		{"a_seeded_reference_chain_over_the_hop_cap", seededRefChain(150, 80), SchemaRefChainTooLong},

		// One graph, two orders. Same definitions, same links, same longest path of 145 —
		// only the order the root lists its two branches in differs. Both must refuse, and
		// they must refuse alike: a bound over a graph that answers by visit order is not
		// a property of the document, and the two ends of one registration do not agree on
		// how a schema's members happen to be ordered.
		{
			"a_shared_reference_tail_with_the_long_branch_first",
			sharedTailRefChain(95, 50, false, "h", "t"),
			SchemaRefChainTooLong,
		},
		{
			"a_shared_reference_tail_with_the_short_branch_first",
			sharedTailRefChain(95, 50, true, "h", "t"),
			SchemaRefChainTooLong,
		},
		// The same graph again, with the tail named so it SORTS before the head. A walk
		// that drains its pending references in name order counts the tail first, so the
		// head's arrival at it finds a target already counted and is measured only if
		// arriving at a known target is measured at all. The two above cannot show that:
		// their head sorts first either way.
		{
			"a_shared_reference_tail_that_sorts_before_its_head",
			sharedTailRefChain(95, 50, false, "z", "a"),
			SchemaRefChainTooLong,
		},
		// And the boundary on that shape, so an exact count is not mistaken for a blanket
		// refusal of shared tails: two branches into one tail are ordinary reuse, and a
		// document whose longest path fits is still a document that fits.
		{"a_shared_reference_tail_at_the_hop_cap", sharedTailRefChain(60, 40, false, "h", "t"), SchemaAccepted},
		{"a_shared_reference_tail_one_hop_over", sharedTailRefChain(60, 41, false, "h", "t"), SchemaRefChainTooLong},
	}
}

// encodingCompileCases are refused for their encoding.
func encodingCompileCases() []compileCase {
	return []compileCase{
		// Refused — the ENCODING, which decides WHICH document the rules above are
		// read against. Each of these got three different answers from the three SDKs
		// before it was pinned here, and none of it was the JSON grammar's doing: it
		// was the byte decode in front of it.
		//
		// NaN and Infinity are not JSON (RFC 8259 §6 excludes them from the grammar),
		// but Python's json.loads accepts all three as an extension.
		{"nan_literal", `{"type":"object","properties":{"k":{"const":NaN}}}`, SchemaMalformed},
		{"infinity_literal", `{"type":"object","properties":{"k":{"const":Infinity}}}`, SchemaMalformed},
		{"negative_infinity_literal", `{"type":"object","properties":{"k":{"const":-Infinity}}}`, SchemaMalformed},
		// A byte order mark. RFC 8259 forbids adding one and permits a parser to
		// ignore one, so both policies conform and the choice had to be made once for
		// all three — Python and JavaScript strip it during the byte decode, Go does
		// not. It is refused: a stripped mark would make the size cap count three
		// bytes the schema does not contain, and a mark is only valid at the start of
		// a JSON text, never inside fora.json where this member lives.
		{"byte_order_mark_before_the_document", "\ufeff" + `{"type":"object"}`, SchemaMalformed},
	}
}

// rawByteCompileCases are compile cases whose input is a byte sequence rather than
// text. Invalid UTF-8 is the reason this exists: Go's encoding/json silently repairs
// an ill-formed byte to U+FFFD, so without an explicit validity check the document
// enforced is not the document served — a `pattern` or `const` carrying one bad byte
// would be enforced with a different character inside it, silently, while the two
// ports refuse the same bytes outright.
var rawByteCompileCases = []struct {
	name string
	raw  []byte
	want SchemaVerdict
}{
	{
		name: "invalid_utf8_inside_a_string",
		raw:  []byte(`{"type":"object","title":"` + "\xff\xfe" + `"}`),
		want: SchemaMalformed,
	},
	{
		name: "invalid_utf8_inside_a_pattern",
		raw:  []byte(`{"type":"object","properties":{"k":{"type":"string","pattern":"^a` + "\xff" + `$"}}}`),
		want: SchemaMalformed,
	},
	{
		name: "a_lone_continuation_byte_at_the_head",
		raw:  []byte("\x80" + `{"type":"object"}`),
		want: SchemaMalformed,
	},

	// What counts as "no schema published", which is the ENFORCEMENT SWITCH: reading
	// a document as blank reads it as "publishes none", and validation is then off.
	// Each language's own idea of whitespace is a different set, so the question is
	// asked over the bytes with RFC 8259's four and nothing else.
	//
	// The byte order mark cases are the ones that motivated this. Decoding before
	// testing for blankness made "mark, then a space" look empty in the TypeScript
	// port, because TextDecoder strips the mark — so the document never reached the
	// rule that refuses a mark, and an Exchange whose configured schema was an empty
	// file saved with one would have run with enforcement silently off while the other
	// two called it malformed.
	{name: "a_byte_order_mark_alone", raw: []byte("\ufeff"), want: SchemaMalformed},
	{name: "a_byte_order_mark_then_only_spaces", raw: []byte("\ufeff  "), want: SchemaMalformed},
	// Whitespace the languages disagree about: U+00A0, U+2028 and U+3000 are space to
	// two of the three and not to the other. None of them is JSON whitespace, so the
	// document is not blank — it is a document that is not JSON.
	{name: "a_no_break_space_alone", raw: []byte("\u00a0"), want: SchemaMalformed},
	{name: "a_line_separator_alone", raw: []byte("\u2028"), want: SchemaMalformed},
	{name: "an_ideographic_space_alone", raw: []byte("\u3000"), want: SchemaMalformed},
	// A vertical tab and a form feed are whitespace to all three languages and to
	// none of JSON. They agreed on the wrong answer before, which no parity test could
	// have caught — only the grammar decides this one.
	{name: "a_vertical_tab_alone", raw: []byte("\v"), want: SchemaMalformed},
	{name: "a_form_feed_alone", raw: []byte("\f"), want: SchemaMalformed},
	// The four that ARE JSON whitespace still read as "publishes none", which is the
	// contract's ordinary case and must keep working.
	{name: "only_json_whitespace", raw: []byte(" \t\r\n"), want: SchemaNotPublished},
}
