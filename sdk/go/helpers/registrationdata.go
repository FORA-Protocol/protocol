package helpers

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"

	"github.com/gowebpki/jcs"
	"google.golang.org/protobuf/types/known/structpb"
)

// MaxRegistrationDataBytes bounds a submitted registration_data payload, measured as
// its RFC 8785 canonical JSON encoding.
//
// The UNIT has to be named, and that is the whole point of this constant. Every other
// cap in this file is over bytes a party actually served; registration_data is not
// served as bytes at all — it arrives as a decoded google.protobuf.Struct — so "16KB"
// means nothing until an encoding is chosen, and two implementations choosing
// privately is the disagreement this package exists to remove. JCS is the choice
// because all three SDKs already compute it for the signing primitive, with a vetted
// canonicalizer each, and because it pins number formatting: a payload carrying 1e300
// is seven bytes to one renderer and three hundred to another.
//
// It bounds WORK, not storage. The schema's own caps bound the schema; nothing bounded
// the payload the schema is applied to, and validation cost is roughly the schema's
// cost multiplied by the elements in the payload — a subschema under `items` is
// counted once by MaxRegistrationSchemaEvaluations and evaluated once per element.
// The multiplier was the unbounded half.
const MaxRegistrationDataBytes = 16384

// MaxRegistrationDataMembers bounds the number of members at the TOP LEVEL of a
// registration_data payload. Top level rather than recursive, deliberately: nested
// bulk is already bounded by the byte cap above, and a recursive count would refuse a
// small document that merely nests, which a business entity legitimately does
// (an address is an object).
const MaxRegistrationDataMembers = 64

// MaxRegistrationDataDepth bounds how deeply a submitted registration_data payload may
// nest, counting JSON containers so a bare `{}` is depth 1. Same number and same
// counting rule as MaxRegistrationSchemaDepth, because it is the same question asked of
// the other document.
//
// It exists because without it the ANSWER depended on the reader's runtime rather than
// on the payload. Canonicalising walks the payload recursively, and where that walk runs
// out of stack differs by language and even by interpreter version — one port refused a
// payload past about five hundred containers on one Python and accepted nine hundred on
// the next, while the other two SDKs accepted every depth tried. A static bound checked
// first turns that into one verdict every implementation reaches.
//
// A business entity nests an address inside an object and stops; the deepest payload in
// the conformance corpus is three.
const MaxRegistrationDataDepth = 32

// RegistrationDataVerdict is the outcome of checking a submitted registration_data
// payload against the bounds above.
type RegistrationDataVerdict int

const (
	// RegistrationDataNoVerdict is the zero value: nothing was decided. It is first so
	// a caller who ignores the result reads "no answer" rather than an acceptance, and
	// it is never returned.
	RegistrationDataNoVerdict RegistrationDataVerdict = iota

	// RegistrationDataAccepted means the payload is within every bound. It says
	// nothing about whether the payload conforms to a published schema — that is
	// RegistrationSchema.Validate, and it runs after this.
	RegistrationDataAccepted

	// RegistrationDataTooLarge means the canonical encoding exceeds
	// MaxRegistrationDataBytes.
	RegistrationDataTooLarge

	// RegistrationDataTooManyMembers means the top level carries more than
	// MaxRegistrationDataMembers members.
	RegistrationDataTooManyMembers

	// RegistrationDataTooDeep means the payload nests more than
	// MaxRegistrationDataDepth containers. The token matches SchemaVerdict's own
	// "too_deep" deliberately: same word, same counting rule, asked of the other
	// document.
	RegistrationDataTooDeep

	// RegistrationDataUncanonicalizable means the payload has NO JSON REPRESENTATION,
	// so it can be neither measured nor stored. The class has two members, and both
	// are values the protobuf binary decoder accepts and protojson refuses:
	//
	//	a NON-FINITE NUMBER, since JSON has no NaN or Infinity while Struct's
	//	number_value is an IEEE-754 double that holds one;
	//
	//	a Value with NO MEMBER OF ITS KIND ONEOF SET, which protojson refuses with
	//	"none of the oneof fields is set".
	//
	// BOTH entry points return this verdict. What differs is which payloads can still
	// reach it. CheckRegistrationDataStruct sees the class in full, on the raw Struct.
	// CheckRegistrationData sees only what survived into a Go map: a real float64 NaN or
	// infinity still fails json.Marshal there, so a map a caller assembled by hand is
	// answered correctly — but a map produced by AsMap has already lost the evidence,
	// because AsMap is not invertible for either member. A non-finite number arrives as
	// the string "NaN", "Infinity" or "-Infinity", which a payload may also carry
	// legitimately, and an unset kind arrives as nil, which is also what a real JSON null
	// gives. So neither member can be MOVED to the map-based face: not because that face
	// cannot answer the verdict, but because after the conversion there is nothing left
	// to answer it about.
	//
	// It is a verdict rather than an error because this face, like the rest of the
	// registration surface, does not throw.
	RegistrationDataUncanonicalizable
)

// String renders the verdict as the token the shared corpus records.
func (v RegistrationDataVerdict) String() string {
	switch v {
	case RegistrationDataNoVerdict:
		return "no_verdict"
	case RegistrationDataAccepted:
		return "accepted"
	case RegistrationDataTooLarge:
		return "too_large"
	case RegistrationDataTooManyMembers:
		return "too_many_members"
	case RegistrationDataTooDeep:
		return "too_deep"
	case RegistrationDataUncanonicalizable:
		return "uncanonicalizable"
	default:
		return "no_verdict"
	}
}

// CheckRegistrationData bounds a submitted registration_data payload that has ALREADY
// been converted to a Go map.
//
// PREFER CheckRegistrationDataStruct. An Exchange holds *structpb.Struct, and neither
// member of the uncanonicalizable class survives the conversion to a map. structpb
// renders a NaN or an infinity as the STRING "NaN", "Infinity" or "-Infinity", and a
// string is a well-formed payload with nothing left to refuse; a Value with no kind set
// renders as nil, which is what a real JSON null gives. Both are indistinguishable from
// a legitimate payload afterwards — an operator legally named NaN is a valid string
// value that has to be accepted — so neither check can be recovered here at any cost.
// They have to run before the conversion.
//
// This function still ANSWERS that verdict, for a caller whose payload never was a
// Struct: a map holding a real float64 NaN fails json.Marshal below and is refused. See
// RegistrationDataUncanonicalizable. What it cannot do is see the cases a conversion
// has already erased.
//
// data is the decoded object. A nil or empty payload is accepted: sending no business
// data is a matter for the published schema's `required` list, not for a size bound.
//
// This runs BEFORE RegistrationSchema.Validate, for the same reason the schema's size
// cap runs before the schema is parsed: the bound exists to stop work, so it has to
// precede the work. An Exchange refuses an over-bound payload outright — this is a
// malformed request rather than a schema failure, so it is NOT
// REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA, which names non-conformance
// to a published schema and applies only when one is published.
func CheckRegistrationData(data map[string]any) RegistrationDataVerdict {
	// The member count is a length check, the cheapest of the four.
	if len(data) > MaxRegistrationDataMembers {
		return RegistrationDataTooManyMembers
	}
	// Depth before anything walks the payload recursively, as canonicalising does. The check is
	// iterative for that reason: a recursive one would hit the very limit it exists to
	// keep the caller away from, raising while discovering that the payload is too deep.
	if registrationDataDepth(data) > MaxRegistrationDataDepth {
		return RegistrationDataTooDeep
	}
	n, err := registrationDataBytes(data)
	if err != nil {
		return RegistrationDataUncanonicalizable
	}
	if n > MaxRegistrationDataBytes {
		return RegistrationDataTooLarge
	}
	return RegistrationDataAccepted
}

// CheckRegistrationDataStruct bounds a submitted registration_data payload in the form
// it actually arrives in: RegisterRequest.GetRegistrationData(), before any conversion.
// This is the entry point an Exchange wants.
//
// It answers the same verdicts as CheckRegistrationData for every payload both can
// see, and it delegates to it for the byte bound so the two cannot drift. What it adds
// is the class the map-based face is blind to: a payload with no JSON representation.
//
// Two kinds of value reach the walk intact and have no JSON form. Struct's number_value
// is an IEEE-754 double, so a NaN or an infinity crosses the wire unchanged —
// structpb.NewNumberValue does not refuse one and the binary codec carries it. And a
// Value may arrive with no member of its kind oneof set at all, which the binary decoder
// accepts and protojson refuses. Either one makes the payload
// RegistrationDataUncanonicalizable: no canonical form, so no measurable size.
//
// Converting first destroys the evidence for both. AsMap renders the non-finite values
// as the strings "NaN", "Infinity" and "-Infinity", which a payload may legitimately
// carry, and renders an unset kind as nil, which is also what a real JSON null gives.
//
// The contract fixes no order between the bounds. Two steps here depend on another:
//
//	member count and depth run FIRST, on the raw Struct, so that a payload already
//	known to be too deep is never converted at all. AsMap walks the whole payload
//	RECURSIVELY, and refusing first skips that work: the binary decoder admits
//	nesting far past this bound, so the payloads this skips are ones that really do
//	arrive over the wire, not only ones built in memory;
//
//	the byte bound is measured only on a payload that passed the no-JSON-form check,
//	for the reason RegisterRequest.registration_data gives: it is defined as the length
//	of the canonical encoding, and a payload with no canonical form has no length to
//	compare — answering "too large" for it would state something untrue.
//
// A nil or empty Struct is accepted, exactly as a nil map is.
func CheckRegistrationDataStruct(data *structpb.Struct) RegistrationDataVerdict {
	if len(data.GetFields()) > MaxRegistrationDataMembers {
		return RegistrationDataTooManyMembers
	}
	depth, noJSONForm := registrationStructWalk(data)
	if depth > MaxRegistrationDataDepth {
		return RegistrationDataTooDeep
	}
	if noJSONForm {
		return RegistrationDataUncanonicalizable
	}
	// Both raw-only guards have passed, so the conversion is now bounded and lossless
	// in the one way that matters. Delegating rather than repeating the byte
	// measurement is what keeps the two entry points from ever answering differently
	// on a payload they can both see.
	return CheckRegistrationData(data.AsMap())
}

// registrationStructWalk returns how many JSON containers the payload nests, counting
// the payload itself as the first, and whether any value in it has no JSON
// representation. It is the raw-Struct counterpart of registrationDataDepth, and it
// counts by the same rule: only containers are pushed, so every frame on the stack is
// one.
//
// One walk answers both questions because the caller asks them in a fixed order. When
// the depth bound is crossed the walk STOPS EARLY and noJSONForm is whatever had been
// seen by then — which is not a defect, because the caller returns the depth verdict
// without reading it. Beyond that point the answer would cost a full traversal of a
// payload already known to be refused.
//
// The walk is ITERATIVE for the reason registrationDataDepth's is: it runs before the
// depth bound is known to hold, so it is the one walk that must survive any input.
func registrationStructWalk(data *structpb.Struct) (depth int, noJSONForm bool) {
	if data == nil {
		return 1, false
	}
	depth = containerDepth(structpb.NewStructValue(data), func(node *structpb.Value) []*structpb.Value {
		var containers []*structpb.Value
		for _, child := range structChildren(node) {
			container, noJSON := classifyStructChild(child)
			if container {
				containers = append(containers, child)
			}
			noJSONForm = noJSONForm || noJSON
		}
		return containers
	})
	return depth, noJSONForm
}

// containerDepth returns how many containers deep the tree below root nests, counting root as
// the first, where children yields the containers directly under a node. The walk is
// ITERATIVE: it runs before the depth bound is known to hold, so it is the one walk that must
// survive any input.
func containerDepth[N any](root N, children func(N) []N) int {
	type frame struct {
		node  N
		depth int
	}
	deepest := 0
	stack := []frame{{node: root, depth: 1}}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if f.depth > deepest {
			deepest = f.depth
		}
		// No need to walk past the bound: the answer is already decided, and a payload
		// deep enough to matter is also deep enough to be expensive to finish walking.
		if f.depth > MaxRegistrationDataDepth {
			return f.depth
		}
		for _, child := range children(f.node) {
			stack = append(stack, frame{node: child, depth: f.depth + 1})
		}
	}
	return deepest
}

// classifyStructChild says whether child is a container the walk descends into, and whether
// it has no JSON form: a non-finite number, or a Value with no member of the kind oneof set.
func classifyStructChild(child *structpb.Value) (container, noJSONForm bool) {
	switch kind := child.GetKind().(type) {
	case *structpb.Value_StructValue, *structpb.Value_ListValue:
		return true, false
	case *structpb.Value_NumberValue:
		return false, math.IsNaN(kind.NumberValue) || math.IsInf(kind.NumberValue, 0)
	case nil:
		// No member of the kind oneof is set. The binary decoder accepts this and
		// protojson refuses it, so the payload has no JSON form. GetKind returns a
		// nil interface both for a Value that carries no kind and for a nil *Value;
		// neither can be rendered, so both belong in this verdict.
		return false, true
	}
	return false, false
}

// structChildren returns the members of a Struct value and the elements of a list value,
// and nothing for any other kind.
func structChildren(node *structpb.Value) []*structpb.Value {
	switch v := node.GetKind().(type) {
	case *structpb.Value_StructValue:
		return slices.Collect(maps.Values(v.StructValue.GetFields()))
	case *structpb.Value_ListValue:
		return v.ListValue.GetValues()
	}
	return nil
}

// registrationDataDepth returns how many JSON containers the payload nests, counting
// the payload object itself as the first. A scalar is a value, not a container, so
// {"a":"x"} nests one — the same rule rawNestingDepth applies to the schema, which
// counts a document's opening braces and brackets and nothing else.
//
// Only containers are pushed, so every frame on the stack is one and the count needs
// no test at the far end. The walk is ITERATIVE: it runs before the depth bound is
// known to hold, so it is the one walk that must survive any input.
func registrationDataDepth(data map[string]any) int {
	if data == nil {
		return 1
	}
	return containerDepth[any](data, func(node any) []any {
		var containers []any
		for _, child := range containerChildren(node) {
			switch child.(type) {
			case map[string]any, []any:
				containers = append(containers, child)
			}
		}
		return containers
	})
}

// containerChildren returns the members of an object and the elements of an array, and
// nothing for any other value.
func containerChildren(node any) []any {
	switch v := node.(type) {
	case map[string]any:
		return slices.Collect(maps.Values(v))
	case []any:
		return v
	}
	return nil
}

// registrationDataBytes returns the length of the payload's RFC 8785 canonical JSON
// encoding. A nil map encodes as the empty object rather than as `null`, so an absent
// payload and an empty one measure the same.
func registrationDataBytes(data map[string]any) (int, error) {
	if data == nil {
		data = map[string]any{}
	}
	raw, err := json.Marshal(data)
	if err != nil {
		// A non-finite float is what JSON cannot represent. It does not arrive here from
		// CheckRegistrationDataStruct, which refuses one on the raw Struct before
		// converting; this guard is what a caller who assembled the map some other way
		// falls back on. Fails closed either way.
		return 0, fmt.Errorf("helpers: registration_data has no JSON form: %w", err)
	}
	canon, err := jcs.Transform(raw)
	if err != nil {
		return 0, fmt.Errorf("helpers: registration_data JCS transform: %w", err)
	}
	return len(canon), nil
}
