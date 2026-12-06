package helpers_test

import (
	"math"
	"strconv"
	"strings"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// nonFiniteNumbers are the numbers JSON cannot write.
var nonFiniteNumbers = []struct {
	name string
	n    float64
}{
	{"positive infinity", math.Inf(1)},
	{"negative infinity", math.Inf(-1)},
	{"not a number", math.NaN()},
}

// TestANonFiniteNumberIsAVerdictNotAPanic covers the one outcome the shared corpus
// cannot: JSON has no way to write NaN or Infinity, which is exactly why a payload
// carrying one has no canonical form — and a decoded map can still hold one, because
// the value came from a language, not from a JSON document.
func TestANonFiniteNumberIsAVerdictNotAPanic(t *testing.T) {
	for _, tc := range nonFiniteNumbers {
		t.Run(tc.name, func(t *testing.T) {
			got := helpers.CheckRegistrationData(map[string]any{"n": tc.n})
			if got != helpers.RegistrationDataUncanonicalizable {
				t.Fatalf("verdict = %s, want uncanonicalizable", got)
			}
		})
	}
}

// nonFiniteStruct builds a registration_data payload carrying one non-finite number at
// the named position. It goes through structpb.NewStruct on purpose: that is the
// constructor an Exchange uses, it does not refuse a non-finite double, and the binary
// codec carries one unchanged — which is why the value reaches a server at all.
func nonFiniteStruct(t *testing.T, position string, n float64) *structpb.Struct {
	t.Helper()
	var payload map[string]any
	switch position {
	case "top level":
		payload = map[string]any{"n": n}
	case "nested object":
		payload = map[string]any{"address": map[string]any{"lat": n}}
	case "list element":
		payload = map[string]any{"scores": []any{1.0, n}}
	default:
		t.Fatalf("unknown position %q", position)
	}
	out, err := structpb.NewStruct(payload)
	if err != nil {
		t.Fatalf("structpb.NewStruct(%s): %v", position, err)
	}
	return out
}

// kindlessStruct builds a payload carrying a Value with NO MEMBER of its kind oneof set,
// at the same three positions nonFiniteStruct uses. structpb.NewStruct cannot produce
// one — there is no Go value that maps to "no kind" — so the Value is assembled directly
// and then ROUND-TRIPPED THROUGH THE BINARY CODEC, which is the point: this is not a
// hand-made object that could never exist, it is what a peer can put on the wire.
func kindlessStruct(t *testing.T, position string) *structpb.Struct {
	t.Helper()
	var payload *structpb.Struct
	switch position {
	case "top level":
		payload = &structpb.Struct{Fields: map[string]*structpb.Value{"n": {}}}
	case "nested object":
		payload = &structpb.Struct{Fields: map[string]*structpb.Value{
			"address": structpb.NewStructValue(&structpb.Struct{
				Fields: map[string]*structpb.Value{"lat": {}},
			}),
		}}
	case "list element":
		payload = &structpb.Struct{Fields: map[string]*structpb.Value{
			"scores": structpb.NewListValue(&structpb.ListValue{
				Values: []*structpb.Value{structpb.NewNumberValue(1), {}},
			}),
		}}
	default:
		t.Fatalf("unknown position %q", position)
	}
	raw, err := proto.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal(%s): %v", position, err)
	}
	var back structpb.Struct
	if err := proto.Unmarshal(raw, &back); err != nil {
		t.Fatalf("the binary codec refused a kind-less Value (%s): %v", position, err)
	}
	return &back
}

// uncanonicalizableMembers is the whole class the raw entry point refuses: every value
// the binary codec accepts and protojson cannot render. Tests range over it rather than
// naming one member, so adding a third member to the class fails whatever it breaks
// instead of silently going untested.
func uncanonicalizableMembers(t *testing.T, position string) map[string]*structpb.Struct {
	t.Helper()
	return map[string]*structpb.Struct{
		"NaN":        nonFiniteStruct(t, position, math.NaN()),
		"+Inf":       nonFiniteStruct(t, position, math.Inf(1)),
		"-Inf":       nonFiniteStruct(t, position, math.Inf(-1)),
		"unset kind": kindlessStruct(t, position),
	}
}

// TestOnlyTheRawStructEntryPointSeesTheUncanonicalizableClass is the unset-kind half of
// the regression below: a Value with no kind set is the SECOND member of the class, and it
// fails in exactly the same shape as a non-finite number. protojson refuses it, the raw
// walk refuses it, and the map-based face accepts it — because AsMap renders an unset
// kind as nil, which is also what a real JSON null gives, so the evidence is gone.
func TestOnlyTheRawStructEntryPointSeesTheUncanonicalizableClass(t *testing.T) {
	for _, position := range []string{"top level", "nested object", "list element"} {
		for name, payload := range uncanonicalizableMembers(t, position) {
			t.Run(position+"/"+name, func(t *testing.T) {
				if _, err := protojson.Marshal(payload); err == nil {
					t.Fatalf("protojson rendered it, so it is not uncanonicalizable")
				}
				if got := helpers.CheckRegistrationDataStruct(
					payload,
				); got != helpers.RegistrationDataUncanonicalizable {
					t.Errorf("raw verdict = %s, want uncanonicalizable", got)
				}
				if got := helpers.CheckRegistrationData(payload.AsMap()); got != helpers.RegistrationDataAccepted {
					t.Errorf("map verdict = %s, want accepted — if this changed, the map face "+
						"gained sight it cannot have and the comment above is now wrong", got)
				}
			})
		}
	}
}

// TestARealJSONNullIsStillAccepted is the other side of the unset-kind refusal. NullValue
// is a kind that IS set, and null is a value JSON can represent, so a payload carrying one
// must pass. Without this, the cheapest wrong fix — treating every nil that AsMap produces
// as uncanonicalizable — would look correct.
func TestARealJSONNullIsStillAccepted(t *testing.T) {
	payload := &structpb.Struct{Fields: map[string]*structpb.Value{"n": structpb.NewNullValue()}}
	if got := helpers.CheckRegistrationDataStruct(payload); got != helpers.RegistrationDataAccepted {
		t.Errorf("verdict = %s, want accepted", got)
	}
}

// TestOnlyTheRawStructEntryPointSeesANonFiniteNumber is the regression this whole face
// was reshaped around. Both halves are asserted together, because the second is what
// makes the first necessary: the raw entry point refuses the payload, and the map-based
// one ACCEPTS the very same payload once structpb has converted it. Drop the raw check
// and two conformant Exchanges answer the same signed request differently.
func TestOnlyTheRawStructEntryPointSeesANonFiniteNumber(t *testing.T) {
	for _, position := range []string{"top level", "nested object", "list element"} {
		for _, tc := range nonFiniteNumbers {
			t.Run(position+"/"+tc.name, func(t *testing.T) {
				payload := nonFiniteStruct(t, position, tc.n)

				if got := helpers.CheckRegistrationDataStruct(
					payload,
				); got != helpers.RegistrationDataUncanonicalizable {
					t.Fatalf("CheckRegistrationDataStruct = %s, want uncanonicalizable", got)
				}
				// Not an aspiration — a statement of what the conversion costs. If this
				// ever starts returning uncanonicalizable, structpb stopped rendering
				// the value as a string and the doc comments naming that behaviour are
				// out of date.
				if got := helpers.CheckRegistrationData(payload.AsMap()); got != helpers.RegistrationDataAccepted {
					t.Fatalf("CheckRegistrationData(AsMap()) = %s, want accepted — "+
						"the documented blindness this entry point exists to route around", got)
				}
			})
		}
	}
}

// TestALiteralNonFiniteStringIsAccepted is why the map-based check cannot be repaired
// in place. After AsMap has run, a NaN and an operator legally named "NaN" are the same
// three bytes. A check that refused the text would refuse a valid registration.
func TestALiteralNonFiniteStringIsAccepted(t *testing.T) {
	for _, text := range []string{"NaN", "Infinity", "-Infinity"} {
		t.Run(text, func(t *testing.T) {
			payload, err := structpb.NewStruct(map[string]any{"legal_name": text})
			if err != nil {
				t.Fatalf("structpb.NewStruct: %v", err)
			}
			if got := helpers.CheckRegistrationDataStruct(payload); got != helpers.RegistrationDataAccepted {
				t.Fatalf("verdict = %s, want accepted", got)
			}
		})
	}
}

// TestTheRawEntryPointPinsTheOrderOfItsChecks covers the two orderings that are
// OBSERVABLE from outside, both of which the proto now states.
//
// The third ordering — member count and depth before AsMap — is not observable here and
// is deliberately not asserted: reversing it would still answer too_deep, because the
// delegate checks depth as well. What that ordering buys is that the recursive
// conversion never runs on a payload whose depth is still unknown, and the guard for it
// is structural: registrationStructWalk is iterative.
func TestTheRawEntryPointPinsTheOrderOfItsChecks(t *testing.T) {
	t.Run("an uncanonicalizable value beats the byte cap", uncanonicalizableBeatsTheByteCap)
	t.Run("the depth bound beats an uncanonicalizable value", depthBeatsUncanonicalizable)
	t.Run("the member count beats non-finite", memberCountBeatsNonFinite)
}

func uncanonicalizableBeatsTheByteCap(t *testing.T) {
	// Both refusals apply. The proto pins this one, because a payload with no
	// canonical form has no length, so "too large" would assert a measurement that
	// was never taken.
	//
	// Ranged over the WHOLE class, for the same reason the depth pair below is: the
	// class has two members, and an order that held for one and not the other would
	// be two different orders wearing one name. The unset-kind member is the one a
	// test written before unset-kind joined the class could not have covered, and it
	// is also the one structpb.NewStruct cannot build — a Value with no kind set has
	// to be written into the Struct directly.
	for name, bad := range map[string]*structpb.Value{
		"NaN":        structpb.NewNumberValue(math.NaN()),
		"+Inf":       structpb.NewNumberValue(math.Inf(1)),
		"-Inf":       structpb.NewNumberValue(math.Inf(-1)),
		"unset kind": {},
	} {
		t.Run(name, func(t *testing.T) {
			payload := &structpb.Struct{Fields: map[string]*structpb.Value{
				"pad": structpb.NewStringValue(strings.Repeat("x", helpers.MaxRegistrationDataBytes+1)),
				"bad": bad,
			}}
			// Both faults are really present, or the test proves nothing: the padding
			// alone must already break the byte cap.
			if got := helpers.CheckRegistrationData(map[string]any{
				"pad": strings.Repeat("x", helpers.MaxRegistrationDataBytes+1),
			}); got != helpers.RegistrationDataTooLarge {
				t.Fatalf("the padding alone answers %s, so this payload does not break the byte cap", got)
			}
			if got := helpers.CheckRegistrationDataStruct(
				payload,
			); got != helpers.RegistrationDataUncanonicalizable {
				t.Errorf("verdict = %s, want uncanonicalizable", got)
			}
		})
	}
}

func depthBeatsUncanonicalizable(t *testing.T) {
	// The pair the proto orders and the branch had left unpinned. Both refusals
	// apply. Depth wins because the canonicalizability answer is only trustworthy
	// once the payload is known to be walkable at all — and because the walk that
	// finds a non-renderable value is the same walk the depth bound exists to stop.
	//
	// Ranged over the WHOLE class, not one member: the class gained unset-kind beside
	// non-finite, and an order that held for one and not the other would be two
	// different orders wearing one name.
	//
	// The offending value sits at TOP LEVEL on purpose. push() resolves every
	// non-container child while the root frame is being processed, so the flag is
	// set before any deeper frame runs. That makes the mutation's answer
	// deterministic too — put the value deep instead and whether the early return
	// has already fired depends on Go map iteration order, so a swapped
	// implementation would fail only sometimes.
	for name, bad := range map[string]*structpb.Value{
		"NaN":        structpb.NewNumberValue(math.NaN()),
		"+Inf":       structpb.NewNumberValue(math.Inf(1)),
		"unset kind": {},
	} {
		t.Run(name, func(t *testing.T) {
			deep := &structpb.Struct{Fields: map[string]*structpb.Value{"leaf": structpb.NewStringValue("x")}}
			for i := 0; i <= helpers.MaxRegistrationDataDepth; i++ {
				deep = &structpb.Struct{Fields: map[string]*structpb.Value{"n": structpb.NewStructValue(deep)}}
			}
			payload := &structpb.Struct{Fields: map[string]*structpb.Value{
				"bad":  bad,
				"deep": structpb.NewStructValue(deep),
			}}
			// Both faults are really present, or the test proves nothing.
			if _, err := protojson.Marshal(payload); err == nil {
				t.Fatalf("payload is renderable, so it is not uncanonicalizable")
			}
			if got := helpers.CheckRegistrationDataStruct(payload); got != helpers.RegistrationDataTooDeep {
				t.Errorf("verdict = %s, want too_deep", got)
			}
		})
	}
}

func memberCountBeatsNonFinite(t *testing.T) {
	// The counts come first because they bound the document the later walks have to
	// cross.
	payload := map[string]any{}
	for i := 0; i <= helpers.MaxRegistrationDataMembers; i++ {
		payload["m"+strconv.Itoa(i)] = math.NaN()
	}
	raw, err := structpb.NewStruct(payload)
	if err != nil {
		t.Fatalf("structpb.NewStruct: %v", err)
	}
	if got := helpers.CheckRegistrationDataStruct(raw); got != helpers.RegistrationDataTooManyMembers {
		t.Fatalf("verdict = %s, want too_many_members", got)
	}
}

// TestAnAbsentPayloadIsAcceptedInEitherForm keeps the two entry points aligned on the
// case a caller hits by accident: an agent that sends no business data at all. Whether
// that is allowed is the published schema's `required` list to decide, not a bound's.
func TestAnAbsentPayloadIsAcceptedInEitherForm(t *testing.T) {
	if got := helpers.CheckRegistrationDataStruct(nil); got != helpers.RegistrationDataAccepted {
		t.Errorf("nil Struct: verdict = %s, want accepted", got)
	}
	if got := helpers.CheckRegistrationDataStruct(&structpb.Struct{}); got != helpers.RegistrationDataAccepted {
		t.Errorf("empty Struct: verdict = %s, want accepted", got)
	}
	// A RegisterRequest that never set the field hands its getter a nil Struct, which is
	// the path an Exchange actually takes.
	var req *forav1.RegisterRequest
	if got := helpers.CheckRegistrationDataStruct(req.GetRegistrationData()); got != helpers.RegistrationDataAccepted {
		t.Errorf("unset field: verdict = %s, want accepted", got)
	}
}

// TestTheZeroVerdictIsNotAnAcceptance guards the ordering of the verdict constants.
// A caller who ignores the result holds the zero value, and it must not read as "this
// payload is fine" — the same property the schema verdict carries.
func TestTheZeroVerdictIsNotAnAcceptance(t *testing.T) {
	var zero helpers.RegistrationDataVerdict
	if zero == helpers.RegistrationDataAccepted {
		t.Fatal("the zero RegistrationDataVerdict is an acceptance")
	}
	if zero.String() != "no_verdict" {
		t.Fatalf("zero verdict renders %q, want %q", zero.String(), "no_verdict")
	}
}
