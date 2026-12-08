package helpers_test

import (
	"math"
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
	case positionTopLevel:
		payload = map[string]any{"n": n}
	case positionNestedObject:
		payload = map[string]any{"address": map[string]any{"lat": n}}
	case positionListElement:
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
	case positionTopLevel:
		payload = &structpb.Struct{Fields: map[string]*structpb.Value{"n": {}}}
	case positionNestedObject:
		payload = &structpb.Struct{Fields: map[string]*structpb.Value{
			"address": structpb.NewStructValue(&structpb.Struct{
				Fields: map[string]*structpb.Value{"lat": {}},
			}),
		}}
	case positionListElement:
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

// The places in a payload where nonFiniteStruct and kindlessStruct put the value. A test
// ranging over the class ranges over payloadPositions too.
const (
	positionTopLevel     = "top level"
	positionNestedObject = "nested object"
	positionListElement  = "list element"
)

var payloadPositions = []string{positionTopLevel, positionNestedObject, positionListElement}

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
	for _, position := range payloadPositions {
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
	for _, position := range payloadPositions {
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

// TestAPayloadWithNoCanonicalFormIsNeverMeasured pins the byte cap's dependency on the
// canonical encoding, which the shared corpus cannot carry, because JSON cannot write the
// values.
//
// The byte cap is defined as the length of the canonical encoding, so a payload that
// has none is refused as uncanonicalizable even when it is also padded past the cap:
// "too large" would assert a measurement that was never taken. Which verdict a payload
// that breaks two independent bounds gets is the implementation's choice, so no test
// pins one. It ranges over the whole class, at every position, through
// uncanonicalizableMembers.
func TestAPayloadWithNoCanonicalFormIsNeverMeasured(t *testing.T) {
	padding := strings.Repeat("x", helpers.MaxRegistrationDataBytes+1)
	// Both faults are really present, or the test proves nothing: the padding alone
	// must already break the byte cap.
	if got := helpers.CheckRegistrationData(map[string]any{"pad": padding}); got != helpers.RegistrationDataTooLarge {
		t.Fatalf("the padding alone answers %s, so the payloads below do not break the byte cap", got)
	}
	for _, position := range payloadPositions {
		for name, payload := range uncanonicalizableMembers(t, position) {
			t.Run(position+"/"+name, func(t *testing.T) {
				payload.Fields["pad"] = structpb.NewStringValue(padding)
				if got := helpers.CheckRegistrationDataStruct(
					payload,
				); got != helpers.RegistrationDataUncanonicalizable {
					t.Errorf("verdict = %s, want uncanonicalizable", got)
				}
			})
		}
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
