package helpers

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"
)

type regDataCase struct {
	name string
	data map[string]any
	want RegistrationDataVerdict
}

// payloadOfCanonicalBytes is a payload whose canonical form is total bytes long,
// built by padding one string value, the same way schemaOfBytes states the schema
// cap's boundary. The envelope is DERIVED rather than counted by hand: the canonical
// form of {"pad":""} is measured through the real face, so a boundary case cannot
// drift into the wrong side of the cap because somebody miscounted the punctuation.
func payloadOfCanonicalBytes(t *testing.T, total int) map[string]any {
	t.Helper()
	envelope, err := registrationDataBytes(map[string]any{"pad": ""})
	if err != nil {
		t.Fatalf("measuring the padding envelope: %v", err)
	}
	return map[string]any{"pad": strings.Repeat("x", total-envelope)}
}

// widePayload is a payload of n top-level members.
func widePayload(n int) map[string]any {
	out := make(map[string]any, n)
	for i := 0; i < n; i++ {
		out["k"+pad2(i)] = "v"
	}
	return out
}

// buildRegDataVectors pins the bounds on a SUBMITTED payload, which are the other half
// of the resource story: the schema's own caps bound the schema, and validation cost is
// the schema's cost multiplied by the elements in the payload.
//
// The measurement is the point of most of these cases. registration_data is not served
// as bytes — it arrives decoded — so the rule names an encoding, and a port that
// measured its own language's rendering instead would agree on the easy cases and part
// on the interesting ones.
func buildRegDataVectors(t *testing.T) []regDataVector {
	t.Helper()

	cases := slices.Concat(
		depthRegDataCases(),
		memberRegDataCases(),
		byteRegDataCases(t),
	)

	// The depth boundary is stated as a pair rather than as "something deep", the way
	// the byte and member caps are. It bounds an axis nothing else did: a deeply nested
	// payload is small and has few top-level members, so neither of the other two caps
	// sees it, and canonicalising it recurses — which made the verdict a property of the
	// reader's runtime until this bound existed.
	//
	// RegistrationDataUncanonicalizable has no vector, and cannot have one: the input
	// that produces it is a non-finite number, which JSON has no way to write down —
	// which is the very reason the verdict exists. Each language asserts it directly
	// instead, the same way the never-echo-a-value rule is a behavioural test rather
	// than a vector.
	out := make([]regDataVector, 0, len(cases))
	for _, c := range cases {
		out = append(out, regDataVectorOf(t, c))
	}
	return out
}

// depthRegDataCases are empty payloads and both sides of the depth boundary.
func depthRegDataCases() []regDataCase {
	return []regDataCase{
		{"an_empty_payload", map[string]any{}, RegistrationDataAccepted},
		{"a_nil_payload", nil, RegistrationDataAccepted},
		// The depth boundary, stated as a pair the way the byte and member caps are.
		// It bounds an axis neither of those sees: a deeply nested payload is small and
		// has few top-level members. Canonicalising walks it recursively, so before this
		// bound existed the verdict came from the reader's runtime — one implementation
		// refused past about five hundred containers on one release of its language and
		// accepted nine hundred on the next.
		{"nesting_at_the_depth_cap", nestedPayload(MaxRegistrationDataDepth), RegistrationDataAccepted},
		{"nesting_one_over_the_depth_cap", nestedPayload(MaxRegistrationDataDepth + 1), RegistrationDataTooDeep},
		// The same boundary on the shape a payload actually takes. The pair above bottoms
		// out in an empty object, which is the one shape where a count of containers and a
		// count of every value agree — so it cannot tell the two rules apart, and a leaf
		// that is a value is what every real payload has.
		{
			"nesting_at_the_depth_cap_with_a_scalar_leaf",
			nestedPayloadScalarLeaf(MaxRegistrationDataDepth),
			RegistrationDataAccepted,
		},
		{
			"nesting_one_over_the_depth_cap_with_a_scalar_leaf",
			nestedPayloadScalarLeaf(MaxRegistrationDataDepth + 1),
			RegistrationDataTooDeep,
		},
		// An array is a container and the scalars inside it are not, so this sits exactly
		// at the cap rather than one over.
		{
			"nesting_at_the_depth_cap_ending_in_an_array_of_scalars",
			nestedPayloadAround(MaxRegistrationDataDepth-1, []any{float64(1), float64(2), float64(3)}),
			RegistrationDataAccepted,
		},
	}
}

// memberRegDataCases are a realistic payload and the member cap.
func memberRegDataCases() []regDataCase {
	return []regDataCase{
		{
			"a_realistic_registration",
			map[string]any{
				"legal_name":           "Thistlecomb GmbH",
				"vat_id":               "DE12345",
				"jurisdiction_country": "DE",
				"address": map[string]any{
					"street": "Hauptstrasse 1", "postal_code": "10115", "city": "Berlin",
				},
			},
			RegistrationDataAccepted,
		},
		// The member cap, on the nose and one over.
		{"members_at_the_cap", widePayload(MaxRegistrationDataMembers), RegistrationDataAccepted},
		{"members_over_the_cap", widePayload(MaxRegistrationDataMembers + 1), RegistrationDataTooManyMembers},
		// BOTH bounds broken at once, and the answer names the FIRST check in the proto's
		// order. Every other case here breaks exactly one bound, so the order between the
		// two counts is a thing all three ports could disagree about while every vector
		// passed: swapping them still refuses this payload, just under the other name, and
		// an agent that switches on the verdict is told the wrong thing about its payload.
		// The pair is a vector rather than three separate language tests because the order
		// is the contract's, not one implementation's.
		{
			"members_over_the_cap_and_nesting_over_the_depth_cap",
			func() map[string]any {
				out := widePayload(MaxRegistrationDataMembers + 1)
				out["deep"] = nestedPayload(MaxRegistrationDataDepth + 1)
				return out
			}(),
			RegistrationDataTooManyMembers,
		},
	}
}

// byteRegDataCases are the byte cap and the encoding it is measured in.
func byteRegDataCases(t *testing.T) []regDataCase {
	t.Helper()
	return []regDataCase{
		// The byte cap, on the nose and one over.
		{"bytes_at_the_cap", payloadOfCanonicalBytes(t, MaxRegistrationDataBytes), RegistrationDataAccepted},
		{"bytes_over_the_cap", payloadOfCanonicalBytes(t, MaxRegistrationDataBytes+1), RegistrationDataTooLarge},
		// ONE top-level member, far over the byte cap. The member count alone would
		// admit this, and so would a flattened count — the bulk is nested.
		{
			"one_member_holding_bulk",
			map[string]any{"contacts": func() []any {
				out := make([]any, 4000)
				for i := range out {
					out[i] = map[string]any{"email": "a@b.example"}
				}
				return out
			}()},
			RegistrationDataTooLarge,
		},
		// The cases that pin the UNIT, and they have to be boundary cases to do it.
		//
		// 1e16 is where a language's ordinary JSON rendering and the canonical one
		// part: JCS spells it 10000000000000000, seventeen characters, because it
		// follows ECMAScript number-to-string, while an ordinary compact dump emits
		// 1e+16, five. A payload sitting one byte over the cap under the canonical
		// spelling therefore sits eleven bytes UNDER it when measured any other way —
		// so a port that reached for its own serializer answers "accepted" here and
		// the vector catches it. Without the boundary the difference is invisible,
		// because both spellings are far below the cap.
		{"a_float_that_only_the_canonical_form_pushes_over", overCapWithFloat(t), RegistrationDataTooLarge},
		{"a_float_the_canonical_form_keeps_under", map[string]any{"n": 1e16}, RegistrationDataAccepted},
	}
}

// overCapWithFloat builds a payload that exceeds the byte cap by exactly one byte
// under the CANONICAL encoding, carrying a float whose canonical spelling is longer
// than an ordinary JSON dump would produce. Measured through the real face rather than
// counted by hand, so the case cannot drift onto the wrong side of the cap.
func overCapWithFloat(t *testing.T) map[string]any {
	t.Helper()
	base, err := registrationDataBytes(map[string]any{"n": 1e16, "pad": ""})
	if err != nil {
		t.Fatalf("measuring the float payload envelope: %v", err)
	}
	data := map[string]any{"n": 1e16, "pad": strings.Repeat("x", MaxRegistrationDataBytes+1-base)}
	got, err := registrationDataBytes(data)
	if err != nil {
		t.Fatalf("measuring the float payload: %v", err)
	}
	if got != MaxRegistrationDataBytes+1 {
		t.Fatalf("float payload measures %d bytes, intended exactly %d",
			got, MaxRegistrationDataBytes+1)
	}
	return data
}

// nestedPayload builds a payload nesting exactly depth JSON containers, counting the
// payload object itself as the first.
func nestedPayload(depth int) map[string]any {
	inner := map[string]any{}
	for i := 1; i < depth; i++ {
		inner = map[string]any{"a": inner}
	}
	return inner
}

// nestedPayloadAround wraps leaf in `maps` objects. The payload nests that many
// containers plus however many leaf is worth: a scalar is a value and adds none, an
// array adds one.
func nestedPayloadAround(maps int, leaf any) map[string]any {
	cur := leaf
	for i := 0; i < maps; i++ {
		cur = map[string]any{"a": cur}
	}
	return cur.(map[string]any)
}

// nestedPayloadScalarLeaf nests containers objects deep and bottoms out in a string,
// which is the shape of every payload that carries data rather than structure.
func nestedPayloadScalarLeaf(containers int) map[string]any {
	return nestedPayloadAround(containers, "x")
}

// regDataVectorOf records the verdict on c's payload.
func regDataVectorOf(t *testing.T, c regDataCase) regDataVector {
	t.Helper()
	got := CheckRegistrationData(c.data)
	if got != c.want {
		t.Fatalf("registration_data vector %s: oracle verdict=%s, intended=%s", c.name, got, c.want)
	}
	data := c.data
	if data == nil {
		// JSON has no way to say "the caller passed nil"; the rule treats an absent
		// payload and an empty one alike, which is what this records.
		data = map[string]any{}
	}
	// Every case is replayed through the RAW entry point too, because that is the one
	// an Exchange calls. The two faces may differ on exactly one input — a non-finite
	// number — and no vector can carry one, since JSON cannot write it down. So on
	// this corpus they must agree case for case, and a difference here is a real
	// divergence rather than the documented one.
	//
	// How high this floor actually is, measured by loosening the code under it:
	// breaking the byte bound in a CheckRegistrationDataStruct that computes its own
	// tail fails here, but breaking its raw member bound does NOT — the delegation to
	// CheckRegistrationData answers too_many_members either way. That is the honest
	// height. The raw member and depth guards exist to keep AsMap from recursing over
	// an unmeasured payload, not to decide a verdict, so no corpus can see them; what
	// this catches is the day the two faces stop sharing a tail.
	raw, err := structpb.NewStruct(data)
	if err != nil {
		t.Fatalf("registration_data vector %s: structpb.NewStruct: %v", c.name, err)
	}
	if rawGot := CheckRegistrationDataStruct(raw); rawGot != got {
		t.Fatalf("registration_data vector %s: CheckRegistrationDataStruct=%s, CheckRegistrationData=%s",
			c.name, rawGot, got)
	}
	return regDataVector{Name: c.name, Data: data, Outcome: verdictOutcome(got.String())}
}
