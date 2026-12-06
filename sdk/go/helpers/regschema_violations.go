package helpers

import (
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

// --- failure reporting --------------------------------------------------------

// violationsFrom flattens a validation failure into one entry per violated
// constraint: the leaves of the cause tree are the individual failures, and the
// interior nodes are the composite keywords that grouped them.
func violationsFrom(verr *jsonschema.ValidationError) []schemaViolation {
	// Deduplication is by (pointer, keyword) — a SET, not a list. Two branches of a
	// failing oneOf can both report `required` at the same pointer, and the three
	// libraries disagree about how many such duplicates they surface: one reports
	// every branch, another reports the composite once with the branches as context.
	// A count that varies by library is a count no shared corpus can pin, so the
	// answer is deliberately the set of DISTINCT constraints that failed. Where a key
	// repeats, the lexicographically smallest text wins, so the prose Go emits does
	// not depend on which duplicate the library happened to walk first.
	seen := map[string]int{}
	var flat []schemaViolation

	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) > 0 {
			for _, c := range e.Causes {
				walk(c)
			}
			return
		}
		kw, text := describeViolation(e.ErrorKind)
		path := clampPointer(jsonPointerOf(e.InstanceLocation))
		key := path + "\x00" + kw
		if at, ok := seen[key]; ok {
			if text < flat[at].Text {
				flat[at].Text = text
			}
			return
		}
		seen[key] = len(flat)
		flat = append(flat, schemaViolation{Path: path, Keyword: kw, Text: text})
	}
	walk(verr)
	if len(flat) == 0 {
		return nil
	}

	// Deterministic order, then the cap. Sorting before capping means the SAME 64
	// entries survive in every language, which is what lets one corpus pin the
	// truncation case at all.
	sort.Slice(flat, func(i, j int) bool {
		if flat[i].Path != flat[j].Path {
			return flat[i].Path < flat[j].Path
		}
		return flat[i].Keyword < flat[j].Keyword
	})
	if len(flat) > MaxRegistrationFieldErrors {
		flat = flat[:MaxRegistrationFieldErrors]
	}
	return flat
}

// jsonPointerOf renders an instance location as an RFC 6901 pointer. The empty
// location is the empty pointer, which addresses registration_data itself — how a
// whole-object failure (oneOf, minProperties) that belongs to no single member is
// reported.
func jsonPointerOf(loc []string) string {
	if len(loc) == 0 {
		return ""
	}
	var b strings.Builder
	for _, tok := range loc {
		b.WriteByte('/')
		b.WriteString(strings.NewReplacer("~", "~0", "/", "~1").Replace(tok))
	}
	return b.String()
}

// Both bounds below are counted in CHARACTERS — Unicode code points — because that
// is what protovalidate's string.max_len counts. Counting bytes instead (Go's
// natural len) makes this SDK clamp earlier than the wire requires and, worse,
// earlier than the other two SDKs do, so the three name DIFFERENT members for the
// same failure. Counting UTF-16 units, JavaScript's natural length, parts from both.

// clampPointer keeps a pointer inside the wire's length bound WITHOUT truncating it.
// A pointer cut mid-token addresses a different member — or none — so an over-long
// one degrades to the longest ANCESTOR that fits: less precise, still true. The empty
// pointer is the floor, and it is always within the bound.
func clampPointer(p string) string {
	if utf8.RuneCountInString(p) <= MaxRegistrationFieldErrorPathLen {
		return p
	}
	best := ""
	for i, r := range p {
		if r != '/' || i == 0 {
			continue
		}
		if utf8.RuneCountInString(p[:i]) > MaxRegistrationFieldErrorPathLen {
			break
		}
		best = p[:i]
	}
	return best
}

// clampText keeps the constraint text inside the wire's bound, cutting only on a
// character boundary: a byte-wise cut through a multi-byte character produces invalid
// UTF-8, and proto.Marshal then refuses the refusal — a failure that appears only on
// the unhappy path, which is the worst place for one. The field also has a minimum of
// one character, so an empty description becomes a generic one rather than a message
// the contract would reject.
func clampText(s string) string {
	if s == "" {
		return "does not conform to the published schema"
	}
	if utf8.RuneCountInString(s) <= MaxRegistrationFieldErrorTextLen {
		return s
	}
	n := 0
	for i := range s {
		if n == MaxRegistrationFieldErrorTextLen {
			return s[:i]
		}
		n++
	}
	return s
}

// describeViolation turns a failure into (keyword, constraint text).
//
// It reads ONLY the constraint side of each error kind. The library's own message
// rendering is never used, because it quotes the offending value — «"DE12345" does
// not match pattern ...» — and the wire contract forbids a refusal from carrying the
// submitted value back out. Everything below names the keyword and, where it is
// short and comes from the SCHEMA rather than the payload, the bound that was
// violated.
func describeViolation(k jsonschema.ErrorKind) (keyword, text string) {
	for _, describe := range violationDescribers {
		if keyword, text = describe(k); keyword != "" {
			return keyword, text
		}
	}
	// Anything the describers do not name still reports the keyword that failed, which
	// is enough to act on and carries nothing off the payload by construction.
	if kp := k.KeywordPath(); len(kp) > 0 {
		last := kp[len(kp)-1]
		return last, "does not satisfy " + last
	}
	return "schema", "does not conform to the published schema"
}

// violationDescribers each name one family of error kinds, and answer an empty
// keyword for a kind outside it.
var violationDescribers = []func(jsonschema.ErrorKind) (keyword, text string){
	describeValueViolation,
	describeSizeViolation,
	describeNumberViolation,
	describeApplicatorViolation,
	describeRefusedContent,
}

// describeValueViolation names what the value itself had to be.
func describeValueViolation(k jsonschema.ErrorKind) (keyword, text string) {
	switch e := k.(type) {
	case *kind.Required:
		return "required", "required: " + strings.Join(e.Missing, ", ")
	case *kind.DependentRequired:
		return "dependentRequired", "dependentRequired: " + strings.Join(e.Missing, ", ")
	case *kind.Type:
		return "type", "must be of type " + strings.Join(e.Want, " or ")
	case *kind.Pattern:
		return "pattern", "must match " + e.Want
	case *kind.Enum:
		// The allowed values come from the schema, not the payload, but they can be
		// long and they are not needed to act on the refusal.
		return "enum", "must be one of the values the schema enumerates"
	case *kind.Const:
		return "const", "must equal the value the schema fixes"
	}
	return "", ""
}

// describeSizeViolation names a length or count bound.
func describeSizeViolation(k jsonschema.ErrorKind) (keyword, text string) {
	switch e := k.(type) {
	case *kind.MinLength:
		return "minLength", "minLength: " + strconv.Itoa(e.Want)
	case *kind.MaxLength:
		return "maxLength", "maxLength: " + strconv.Itoa(e.Want)
	case *kind.MinProperties:
		return "minProperties", "minProperties: " + strconv.Itoa(e.Want)
	case *kind.MaxProperties:
		return "maxProperties", "maxProperties: " + strconv.Itoa(e.Want)
	case *kind.MinItems:
		return "minItems", "minItems: " + strconv.Itoa(e.Want)
	case *kind.MaxItems:
		return "maxItems", "maxItems: " + strconv.Itoa(e.Want)
	}
	return "", ""
}

// describeNumberViolation names a numeric bound.
func describeNumberViolation(k jsonschema.ErrorKind) (keyword, text string) {
	switch e := k.(type) {
	case *kind.Minimum:
		return "minimum", "minimum: " + e.Want.RatString()
	case *kind.Maximum:
		return "maximum", "maximum: " + e.Want.RatString()
	case *kind.ExclusiveMinimum:
		return "exclusiveMinimum", "exclusiveMinimum: " + e.Want.RatString()
	case *kind.ExclusiveMaximum:
		return "exclusiveMaximum", "exclusiveMaximum: " + e.Want.RatString()
	case *kind.MultipleOf:
		return "multipleOf", "multipleOf: " + e.Want.RatString()
	}
	return "", ""
}

// describeApplicatorViolation names a keyword that applies subschemas.
func describeApplicatorViolation(k jsonschema.ErrorKind) (keyword, text string) {
	switch k.(type) {
	case *kind.OneOf:
		return "oneOf", "must match exactly one branch of oneOf"
	case *kind.AnyOf:
		return "anyOf", "must match at least one branch of anyOf"
	case *kind.AllOf:
		return "allOf", "must match every branch of allOf"
	case *kind.Not:
		return "not", "must not match the schema under not"
	case *kind.Contains:
		return "contains", "must contain a matching item"
	case *kind.PropertyNames:
		return "propertyNames", "property name does not match propertyNames"
	}
	return "", ""
}

// describeRefusedContent names content the schema does not admit at all.
func describeRefusedContent(k jsonschema.ErrorKind) (keyword, text string) {
	switch k.(type) {
	case *kind.UniqueItems:
		return "uniqueItems", "items must be unique"
	case *kind.AdditionalProperties:
		// The offending property NAMES are omitted: they come off the payload, and a
		// member name an operator chose is as much their data as its value.
		return "additionalProperties", "additional properties are not allowed"
	case *kind.FalseSchema:
		return "false", "not allowed by the schema"
	}
	return "", ""
}
