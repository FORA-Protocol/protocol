package main

import (
	"fmt"
	"regexp"
	"strings"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	protovalidate "buf.build/go/protovalidate"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// This file holds what keeps each mutant to one fault: the check that refuses a
// mutant protovalidate reports with more than its target rule, and the edge builders
// that choose values and baselines so the target rule is the only one a mutant trips.

// requireOneFault stops the run unless protovalidate reported exactly the rule the
// mutant targets. Several violations of that one rule (two list items, say) are one
// fault; any other rule beside it is a second.
func requireOneFault(id, want string, ids []string) {
	if got := dedupe(ids); len(got) != 1 || got[0] != want {
		die("mutant %s must trip only rule %q, got %v", id, want, got)
	}
}

// fieldBases are the baselines a field's cases start from when the message seed is
// the wrong start for that one field: the seed's other fields satisfy a message CEL
// rule only while this field keeps its seed value, so every mutant of the field would
// trip that rule beside its own. Keyed by "<Message>.<field>". Each base is a valid
// instance, checked like a seed. A key that names no field changes nothing, and
// requireOneFault then stops the run on that field's first mutant.
func fieldBases() map[string]proto.Message {
	return map[string]proto.Message{
		// The Pricing seed is FREE, and pricing.free.zero_rate refuses a FREE price
		// whose rate is not zero. A FLAT price puts no rule on the rate's value, so its
		// rate mutants trip the rate's own pattern or length alone.
		"Pricing.rate": &forav1.Pricing{
			Model:    forav1.PricingModel_PRICING_MODEL_FLAT,
			Rate:     "1.00",
			Currency: "USD",
		},
		// The RegistrationFailure seed carries field_errors, which
		// registration_failure.field_errors_scoped_to_invalid_data allows only under
		// INVALID_REGISTRATION_DATA. Without field_errors, any reason the enum rules
		// refuse is refused by those rules alone.
		"RegistrationFailure.reason": &forav1.RegistrationFailure{
			Reason: forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA,
		},
	}
}

// fieldBase returns the baseline fd's cases start from: its fieldBases entry when it
// has one, otherwise the message baseline.
func fieldBase(
	v protovalidate.Validator,
	base protoreflect.Message,
	fd protoreflect.FieldDescriptor,
) protoreflect.Message {
	key := string(fd.ContainingMessage().Name()) + "." + string(fd.Name())
	fb, ok := fieldBases()[key]
	if !ok {
		return base
	}
	if err := v.Validate(fb); err != nil {
		die("field base %s is not valid: %v", key, err)
	}
	return fb.ProtoReflect()
}

// lengthEdges emits the too_short and too_long mutants of a string with rules r, each
// label carrying prefix; set writes the value into the message (the field itself, or
// one more list item).
func lengthEdges(r *validate.StringRules, prefix string, set func(m protoreflect.Message, s string)) []edge {
	var es []edge
	if n := r.GetMinLen(); n > 0 {
		s := strings.Repeat("a", int(n)-1)
		if s, ok := onlyLengthFault(s, r.GetPattern()); ok {
			es = append(es, edge{
				label: prefix + "too_short", want: "string.min_len",
				apply: func(m protoreflect.Message) { set(m, s) },
			})
		}
	}
	if n := r.GetMaxLen(); n > 0 {
		s := strings.Repeat("a", int(n)+1)
		if s, ok := onlyLengthFault(s, r.GetPattern()); ok {
			es = append(es, edge{
				label: prefix + "too_long", want: "string.max_len",
				apply: func(m protoreflect.Message) { set(m, s) },
			})
		}
	}
	return es
}

// onlyLengthFault returns a string as long as s that the pattern accepts, so a length
// mutant breaks its length rule and not the pattern too. A run of "a" serves when the
// pattern takes it. Otherwise the value is the first non-empty stringSamples entry the
// pattern accepts, padded with its own last byte: "/x" pads to an absolute path, "0"
// to a decimal.
//
// The second result is false when s is "": the only string shorter than min_len 1 is
// "", and a pattern that refuses "" refuses it too. That min_len can never fail alone,
// so it gets no mutant; the pattern's own mutants cover the pattern. For any longer s
// that no sample fits, the run stops: a stringSamples entry for that pattern is missing.
func onlyLengthFault(s, pattern string) (string, bool) {
	if pattern == "" {
		return s, true
	}
	re := regexp.MustCompile(pattern)
	if re.MatchString(s) {
		return s, true
	}
	if s == "" {
		return "", false
	}
	for _, sample := range stringSamples {
		if sample == "" || len(sample) > len(s) || !re.MatchString(sample) {
			continue
		}
		padded := sample + strings.Repeat(sample[len(sample)-1:], len(s)-len(sample))
		if re.MatchString(padded) {
			return padded, true
		}
	}
	die("no %d-byte value matches pattern %q; add a stringSamples entry that fits it", len(s), pattern)
	return "", false
}

// tooManyEdge pads the list one item past max_items. It repeats the baseline's own
// first item when the baseline has one: the seed chose that item to satisfy the rules
// the enclosing message places on its items (an Offer's term carries no pricing),
// which the auto-filled good item does not know. On a unique list each padding item
// is the first one with its index appended, so the mutant trips max_items without
// also tripping repeated.unique. The contract's only unique list holds strings.
func tooManyEdge(fd protoreflect.FieldDescriptor, r *validate.RepeatedRules, good protoreflect.Value) edge {
	n := int(r.GetMaxItems()) + 1
	return edge{label: "too_many", want: "repeated.max_items", apply: func(m protoreflect.Message) {
		l := m.Mutable(fd).List()
		pad := good
		if l.Len() > 0 {
			pad = l.Get(0)
		}
		for i := l.Len(); i < n; i++ {
			if r.GetUnique() {
				l.Append(protoreflect.ValueOfString(fmt.Sprintf("%s%d", pad.String(), i)))
				continue
			}
			l.Append(pad)
		}
	}}
}
