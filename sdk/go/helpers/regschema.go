package helpers

import (
	"bytes"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// Safe validation of a published registration schema.
//
// An Exchange MAY publish AccountRegistration.data_schema in its fora.json: a JSON
// Schema describing the RegisterRequest.registration_data it expects. Two parties
// read that schema and MUST agree — the Exchange enforcing it on the way in, and a
// client pre-checking a payload before it signs and sends one. A payload that
// passes one and fails the other is the failure this face exists to remove, so the
// rules live here once rather than in each consumer's choice of library.
//
// The client's copy is the harder half: it arrives out of a THIRD PARTY's manifest,
// which makes a schema an attacker-influenced input reached before any signature is
// checked. Three properties follow, and the field's contract states all three:
//
//	Remote $ref is not resolved. A schema that could point at a URL would make
//	every reader an SSRF vector aimed at an address its author chose. Only
//	same-document references are admitted, and the compiler is given an explicitly
//	REFUSING loader, so a reference this package missed fails closed rather than
//	being read off disk — which is what the library does when left to its default.
//
//	The dialect is pinned. Draft 2020-12 only: a validator that silently accepted
//	an older draft would apply DIFFERENT semantics to the same document than a peer
//	that refused it, which is the disagreement this face exists to prevent.
//
//	Resources are bounded. A size cap, a nesting-depth cap, an evaluation-cost cap
//	and a narrowed `pattern` alphabet, all measured before the schema is compiled.
//
// `pattern` needs two different mechanisms, and treating it as one problem is the
// mistake this face made first. Draft 2020-12 patterns are ECMA-262, and the three
// SDKs run three different engines over them.
//
//	Some constructs one engine cannot express at all — RE2 has no lookaround, and
//	JavaScript has no inline flags. Those are REFUSED, because no amount of care at
//	the call site reconciles them.
//
//	Others every engine compiles and then reads DIFFERENTLY. `\d` is Unicode-aware
//	in Python and ASCII in RE2 and ECMA-262; Python's `$` also matches before a
//	trailing newline. Refusing those would gut the feature — they appear in almost
//	every real pattern — so instead the ODD ONE OUT is corrected. Go and JavaScript
//	already agree; the Python port compiles with its ASCII flag and rewrites `$`, so
//	all three match the same strings.
//
// The second kind is the dangerous one, because nothing errors: two conformant
// validators both compile the pattern and then disagree about which payloads
// conform. It is also why the shared corpus records what a pattern MATCHES and not
// only whether the schema was admitted — an alphabet that is merely asserted is one
// nobody can check.
//
// Work is bounded twice, because the two phases have different cost drivers. The
// size and depth caps bound the DOCUMENT; they say nothing about how much work
// checking a payload against it takes, and a 1.6KB schema five levels deep can cost
// tens of seconds. MaxRegistrationSchemaEvaluations bounds that statically, before
// anything runs. A compile timeout bounds the other phase, whose cost lives in regex
// compilation and reference resolution rather than in branch count.
//
// Everything here is pure: bytes in, verdict out, no IO and no state, which is why
// it sits in the IO-free tier and can run before any network or database is touched.

// isJSONBlank reports whether raw carries nothing but JSON whitespace, which is what
// "this Exchange publishes no data_schema" looks like in bytes.
//
// The definition is RFC 8259's and nothing wider: space, tab, carriage return and line
// feed. It is deliberately NOT each language's idea of whitespace, because that is
// three different sets — Go's unicode.IsSpace takes U+00A0 and U+3000, a Python
// bytes.strip() takes neither, and JavaScript's String.trim takes both plus a leading
// byte order mark. This gate decides the ENFORCEMENT SWITCH: reading a document as
// blank means reading it as "no schema published", which turns validation off. So it
// has to be the same question in all three, asked over the bytes AS SERVED rather than
// over a decoded string — decoding is itself where one of those disagreements lives,
// and a mark or an ill-formed byte must survive to reach the rule that refuses it.
func isJSONBlank(raw []byte) bool {
	for _, b := range raw {
		if b != 0x20 && b != 0x09 && b != 0x0D && b != 0x0A {
			return false
		}
	}
	return true
}

// SchemaVerdict is the outcome of compiling a published data_schema.
type SchemaVerdict int

const (
	// SchemaNoVerdict is the zero value: nothing was decided. It is first so that a
	// caller who ignores the verdict entirely reads "no answer" rather than an
	// acceptance, and it is never returned.
	SchemaNoVerdict SchemaVerdict = iota

	// SchemaAccepted means the schema passed every rule and is usable.
	SchemaAccepted

	// SchemaMalformed means the bytes are not JSON, or the document is not a JSON
	// object at its top level. 2020-12 would admit a bare boolean as a schema, but
	// data_schema is a google.protobuf.Struct and cannot carry one.
	SchemaMalformed

	// SchemaWrongDialect means a $schema in the document names a dialect other than
	// draft 2020-12.
	SchemaWrongDialect

	// SchemaRemoteRef means a reference points outside the document. Separate from
	// SchemaMalformed because it is the one refusal that describes an attack rather
	// than a mistake, and an operator reading it should look at who authored the
	// schema, not at whether it parses.
	SchemaRemoteRef

	// SchemaTooLarge means the raw bytes exceed MaxRegistrationSchemaBytes.
	SchemaTooLarge

	// SchemaTooDeep means the document nests past MaxRegistrationSchemaDepth.
	SchemaTooDeep

	// SchemaUnsafePattern means a `pattern` uses a construct outside the alphabet
	// all three SDK languages can express identically.
	SchemaUnsafePattern

	// SchemaTooComplex means checking a payload against the schema would cost more
	// than MaxRegistrationSchemaEvaluations. The document itself may be small: this
	// bounds the work, which the size and depth caps do not.
	SchemaTooComplex

	// SchemaRefCycle means a reference chain returns to a schema already on it. The
	// cycle is legal JSON Schema — it is how a recursive structure is written — but
	// its evaluation cost has no static bound, and it is what makes two of the three
	// ports abort rather than answer. Registration data describes a business entity,
	// which is not a recursive shape, so refusing the construct costs nothing real.
	// Separate from SchemaTooComplex because the remedy is different: a cycle is a
	// modelling choice to undo, not a budget to trim.
	SchemaRefCycle

	// SchemaRefChainTooLong means a reference chain is longer than
	// MaxRegistrationSchemaRefHops. It is its own verdict rather than SchemaTooComplex
	// or SchemaTooDeep because it is its own rule: a flat chain is cheap to evaluate and
	// shallow to nest, and neither of those caps can see it.
	SchemaRefChainTooLong

	// SchemaCompileTimeout means compilation ran past RegistrationSchemaCompileTimeout.
	SchemaCompileTimeout

	// SchemaUncompilable means the document is well-formed JSON, passes the rules
	// above, and is still not a valid 2020-12 schema — including a same-document
	// reference that resolves to nothing.
	SchemaUncompilable

	// SchemaNotPublished means there was no schema to compile: the Exchange publishes
	// none. It is a verdict rather than an error because it is a normal, common state
	// with its own contract — registration_data passes through uninspected — and
	// because collapsing it into a refusal would leave a caller unable to tell "there
	// is nothing to enforce" from "I refused to enforce what I was given".
	SchemaNotPublished
)

// schemaVerdictNames is the token each verdict is written as.
var schemaVerdictNames = map[SchemaVerdict]string{
	SchemaNoVerdict:       "no_verdict",
	SchemaAccepted:        "accepted",
	SchemaMalformed:       "malformed",
	SchemaWrongDialect:    "wrong_dialect",
	SchemaRemoteRef:       "remote_ref",
	SchemaTooLarge:        "too_large",
	SchemaTooDeep:         "too_deep",
	SchemaUnsafePattern:   "unsafe_pattern",
	SchemaTooComplex:      "too_complex",
	SchemaRefCycle:        "ref_cycle",
	SchemaRefChainTooLong: "ref_chain_too_long",
	SchemaCompileTimeout:  "compile_timeout",
	SchemaUncompilable:    "uncompilable",
	SchemaNotPublished:    "not_published",
}

// String renders the verdict as the stable token the shared conformance vectors
// record, so a port asserts against the same word rather than a number whose
// meaning depends on declaration order.
func (v SchemaVerdict) String() string {
	if name, ok := schemaVerdictNames[v]; ok {
		return name
	}
	return fmt.Sprintf("SchemaVerdict(%d)", int(v))
}

// RegistrationSchema is a compiled, accepted data_schema. It is immutable and safe
// for concurrent use, so a server compiles the operator's schema once at start-up
// and a client caches one per Exchange.
type RegistrationSchema struct {
	sch *jsonschema.Schema
}

// CompileRegistrationSchema checks a published data_schema against every rule above
// and compiles it.
//
// raw is the schema AS SERVED — the exact UTF-8 bytes of the data_schema member in
// fora.json — because MaxRegistrationSchemaBytes is defined over those bytes.
//
// The schema is non-nil only on SchemaAccepted. There is no error return: every way
// this can fail is a property of the schema, and both callers need to know WHICH,
// not merely that something went wrong. They read the same refusal differently, and
// that difference is the contract:
//
//	A CLIENT pre-checking a payload treats any non-accepted verdict as "do not
//	pre-check" and sends anyway. The field's contract says so for an oversized
//	schema, and it generalises: a local check that cannot run must not become a
//	local veto, because the Exchange's own enforcement is the deciding one and a
//	client that refused here would block a payload the Exchange would have taken.
//
//	An EXCHANGE compiling its OWN configured schema treats the same verdict as an
//	operator misconfiguration of this deployment. Nothing about a third party is
//	involved, and serving a manifest advertising a schema it cannot itself enforce
//	is the one outcome it must not reach.
func CompileRegistrationSchema(raw []byte) (*RegistrationSchema, SchemaVerdict) {
	doc, v := decodeSchemaDocument(raw)
	if v != SchemaAccepted {
		return nil, v
	}
	if v := scanRegistrationSchema(doc); v != SchemaAccepted {
		return nil, v
	}
	// The work bound, still before the compiler is involved. This is also where a
	// reference cycle and a same-document reference that resolves to nothing are
	// found, because counting the cost means following every reference to its target.
	if v := checkEvaluationCost(doc); v != SchemaAccepted {
		return nil, v
	}

	c := jsonschema.NewCompiler()
	// An explicitly REFUSING loader, not the absence of one. The library installs a
	// FileLoader by default, so leaving this unset does not mean "resolves nothing" —
	// it means a reference the scan above missed is read off local disk. The scan is
	// the rule the ports implement; this is the backstop under it, and it has to be
	// installed to exist.
	c.UseLoader(refusingSchemaLoader{})
	c.DefaultDraft(jsonschema.Draft2020)
	// format / contentEncoding / contentMediaType stay ANNOTATIONS, never assertions.
	// The three languages' libraries default differently, so leaving this to a
	// default would make the same document conform in one SDK and not in another.
	const schemaURL = "fora:registration-data-schema"
	if err := c.AddResource(schemaURL, doc); err != nil {
		return nil, SchemaUncompilable
	}
	sch, v := compileWithin(c, schemaURL, RegistrationSchemaCompileTimeout)
	if v != SchemaAccepted {
		return nil, v
	}
	return &RegistrationSchema{sch: sch}, SchemaAccepted
}

// decodeSchemaDocument applies the rules that read the raw bytes, in order, and returns the
// document as a JSON object. Its verdict is SchemaAccepted when the document may go on to the
// scan.
func decodeSchemaDocument(raw []byte) (map[string]any, SchemaVerdict) {
	// Nothing to compile is its own answer, not a malformed document. An Exchange
	// that publishes no data_schema is the contract's ordinary case.
	if isJSONBlank(raw) {
		return nil, SchemaNotPublished
	}
	// Size first, on the bytes as served and before any parse: an oversized document
	// must not be decoded to find out that it was oversized.
	if len(raw) > MaxRegistrationSchemaBytes {
		return nil, SchemaTooLarge
	}
	// The ENCODING, still on the raw bytes, because every rule below is stated over a
	// document and these two decide which document that is.
	//
	// Invalid UTF-8 is refused rather than repaired. encoding/json silently replaces
	// an ill-formed byte with U+FFFD, so without this check the schema compiled here
	// is not the schema that was served — a `const` or a `pattern` carrying one bad
	// byte would be enforced with a different character in it, and the two ports
	// refuse the same document outright. RFC 8259 requires UTF-8 for interchange.
	//
	// A byte order mark is refused too. RFC 8259 forbids adding one and lets a parser
	// ignore one, so both policies conform and the choice has to be made once for all
	// three: Python's json.loads strips it from bytes and JavaScript's TextDecoder
	// strips it by default, while Go's parser does not, and three implementations
	// disagreeing about the same document is the failure this face exists to prevent.
	// Refusing is the side that keeps MaxRegistrationSchemaBytes honest — a stripped
	// mark would make the cap count three bytes that the schema does not contain. It
	// also cannot legitimately occur on the wire: a mark is only valid at the start of
	// a JSON text, and data_schema is a member INSIDE fora.json.
	if !utf8.Valid(raw) {
		return nil, SchemaMalformed
	}
	if bytes.HasPrefix(raw, utf8BOM) {
		return nil, SchemaMalformed
	}
	// Depth SECOND, and still on the raw bytes — before the document is handed to a
	// JSON parser rather than after. Every parser here descends recursively, and two
	// of the three abort on a deeply nested document in a way this face cannot map
	// onto a verdict: Python raises RecursionError, which is not the exception a
	// malformed document raises. Checking after the parse therefore means the check
	// that exists to stop a hostile document is reached only for documents that were
	// harmless enough to parse. Lexical counting needs no recursion at all.
	if rawNestingDepth(raw) > MaxRegistrationSchemaDepth {
		return nil, SchemaTooDeep
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, SchemaMalformed
	}
	// A JSON OBJECT and nothing else. 2020-12 admits a bare boolean as a schema, but
	// data_schema is a google.protobuf.Struct, which carries an object — so a boolean
	// cannot reach this face over the wire at all, and admitting one would pin
	// behaviour for a document the contract has no way to transport.
	obj, isObject := doc.(map[string]any)
	if !isObject {
		return nil, SchemaMalformed
	}
	return obj, SchemaAccepted
}

// refusingSchemaLoader is the SSRF backstop. Every reference that reaches it has
// already escaped the scan, so the only correct answer is to refuse — never to read
// a file, and never to dial.
type refusingSchemaLoader struct{}

func (refusingSchemaLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("helpers: refusing to resolve %q: a registration schema must be self-contained", url)
}

// compileWithin runs the compiler under a wall clock.
//
// The goroutine is abandoned rather than cancelled, because the library takes no
// context. That is tolerable HERE and would not be on the validate path: the input
// is already bounded to 16KB, the branch count is already bounded, and compilation
// happens once per schema rather than once per payload — so the abandoned work is
// bounded and terminates on its own. The caller gets an answer either way.
func compileWithin(c *jsonschema.Compiler, url string, budget time.Duration) (*jsonschema.Schema, SchemaVerdict) {
	type result struct {
		sch *jsonschema.Schema
		err error
	}
	done := make(chan result, 1) // buffered: the abandoned goroutine must not block forever
	go func() {
		sch, err := c.Compile(url)
		done <- result{sch: sch, err: err}
	}()
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case r := <-done:
		if r.err != nil {
			return nil, SchemaUncompilable
		}
		return r.sch, SchemaAccepted
	case <-timer.C:
		return nil, SchemaCompileTimeout
	}
}

// Validate checks a registration_data payload against the schema and names what
// failed. A nil result means the payload conforms.
//
// data is the decoded object — RegisterRequest.GetRegistrationData().AsMap() at a
// call site. The result is ready to hand straight to RegistrationFailureDetail
// alongside REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA.
//
// Two properties of the output are contract, not presentation:
//
//	No entry ever echoes a submitted value. `error` states the CONSTRAINT that was
//	violated and nothing else — the same leakage rule ErrorDetail.message carries,
//	and it has teeth here because a refusal travels back over the wire while
//	registration_data is an operator's business data. The underlying library's own
//	messages quote the offending value, so this face builds its text from the failed
//	keyword instead of rendering the library's.
//
//	The order is deterministic. Entries are deduplicated and sorted by path, then by
//	keyword, before the list is capped. Three validators walk a failing document in
//	three different orders, so an unsorted list is one no shared corpus could pin.
//
// A nil receiver reports no failures, because "no schema" means "nothing to enforce"
// — the pass-through case an Exchange publishing no data_schema is entitled to, and
// the case a client is REQUIRED to fall into when it cannot check locally. Note what
// that implies: a caller that drops the verdict from CompileRegistrationSchema holds
// nil after every refusal too, and this call then reports success. That is correct for
// a client, whose refusal is "send anyway and let the Exchange decide", and wrong for
// an Exchange, which must treat any verdict other than SchemaAccepted or
// SchemaNotPublished as a misconfiguration of its own deployment. The verdict is the
// only thing that separates the two, so an Exchange must not discard it.
func (s *RegistrationSchema) Validate(data map[string]any) []*forav1.RegistrationFieldError {
	if s == nil || s.sch == nil {
		return nil
	}
	// A validator handed nothing still has a schema to answer against: `required` on
	// an absent object is a failure at the root, not a pass.
	var inst any = data
	if data == nil {
		inst = map[string]any{}
	}
	vs := s.violations(inst)
	if len(vs) == 0 {
		return nil
	}
	out := make([]*forav1.RegistrationFieldError, 0, len(vs))
	for _, v := range vs {
		out = append(out, &forav1.RegistrationFieldError{
			Path:  v.Path,
			Error: clampText(v.Text),
		})
	}
	return out
}

// reasonInvalidRegistrationData is the reason token of a registration_data payload that
// breaks the published data_schema (see RegistrationSchema.Check).
const reasonInvalidRegistrationData = "invalid_registration_data"

// Check reports whether data conforms: nil when it does, and otherwise a RefusalError with
// the reason token invalid_registration_data that counts the constraints it breaks. Validate
// names them.
func (s *RegistrationSchema) Check(data map[string]any) error {
	failures := s.Validate(data)
	if len(failures) == 0 {
		return nil
	}
	return &RefusalError{
		Reason: reasonInvalidRegistrationData,
		Err:    fmt.Errorf("helpers: registration_data breaks %d constraint(s) of the data_schema", len(failures)),
	}
}

// schemaViolation is one constraint failure before it is narrowed to the wire's
// two-field shape. The keyword is kept because it — not the prose — is what the
// shared conformance corpus pins: `error` wording is validator-defined and varies
// across implementations by contract, while the failed keyword is the same word in
// every JSON Schema library.
type schemaViolation struct {
	Path    string
	Keyword string
	Text    string
}

// violations is the whole validation answer, deduplicated, deterministically
// ordered and capped. Validate narrows it to the wire shape; the vector emitter
// reads it whole so the corpus can record the keyword alongside the pointer.
func (s *RegistrationSchema) violations(inst any) []schemaViolation {
	err := s.sch.Validate(inst)
	if err == nil {
		return nil
	}
	var verr *jsonschema.ValidationError
	if !errors.As(err, &verr) {
		// The library returns only *ValidationError from Validate. If that ever stops
		// being true, report the whole object as failing rather than claim it passed.
		return []schemaViolation{{Path: "", Keyword: "schema", Text: "does not conform to the published schema"}}
	}
	return violationsFrom(verr)
}

// isRegistrationSchemaDialect accepts the 2020-12 identifier in the two spellings
// that name the same dialect: with and without the empty fragment a URI reference
// to the whole document may carry.
func isRegistrationSchemaDialect(s string) bool {
	return s == RegistrationSchemaDialect || s == RegistrationSchemaDialect+"#"
}
