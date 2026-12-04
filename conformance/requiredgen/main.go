// Command requiredgen emits required_fields.json: per message, the JSON field
// names whose proto ZERO value is rejected by the field's own protovalidate rule
// (an enum not_in:[0], a string min_len≥1 or a pattern that rejects "", a numeric
// gte≥1, or an explicit required). Those fields are required on the wire but the
// JSON Schema protoschema emits leaves them optional; merge_schema reads this
// manifest to mark them `required` (and drop the zero default) so the generated
// Pydantic/Zod reject omission, matching the Go server.
//
// This is the single, authoritative source of "is the zero value invalid" (the same
// Go protovalidate the conformance corpus is labeled against), consumed by
// scripts/gen-sdk-types.sh so the Python bridge does not re-implement the rule
// semantics.
package main

import (
	"fmt"
	"regexp"
	"sort"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	protovalidate "buf.build/go/protovalidate"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/FORA-Protocol/protocol/conformance"
	"github.com/FORA-Protocol/protocol/conformance/genio"
)

func main() {
	// Fail fast on a cross-package bare-name collision: this manifest (and merge_schema.py,
	// which consumes it) key by bare message name, so a duplicate would silently clobber.
	// corpusgen guards the same way; doing it here closes the standalone gen-sdk-types.sh
	// path, which runs this generator but not corpusgen.
	if err := conformance.AssertUniqueBareNames(); err != nil {
		panic(err)
	}
	out := genio.OutputPath("required_fields.json")
	req := map[string][]string{}
	conformance.EachMessage(func(md protoreflect.MessageDescriptor) {
		var names []string
		for i := 0; i < md.Fields().Len(); i++ {
			fd := md.Fields().Get(i)
			if zeroRejected(fd) {
				names = append(names, string(fd.Name()))
			}
		}
		if len(names) > 0 {
			sort.Strings(names)
			req[string(md.Name())] = names
		}
	})
	if err := genio.WriteJSON(out, req); err != nil {
		panic(err)
	}
}

// zeroRejected reports whether fd's zero/absent value is rejected by its own
// field rule. Fields with explicit presence (optional, message, oneof member)
// are exempt unless they carry an explicit `required` — protovalidate skips an
// unset presence-tracking field, so its absence is valid.
func zeroRejected(fd protoreflect.FieldDescriptor) bool {
	fr, err := protovalidate.ResolveFieldRules(fd)
	if err != nil || fr == nil {
		return false
	}
	if fr.GetRequired() {
		return true
	}
	if fd.HasPresence() {
		return false
	}
	if enumRejectsZero(fr.GetEnum()) || stringRejectsZero(fr.GetString()) ||
		int64RejectsZero(fr.GetInt64()) || int32RejectsZero(fr.GetInt32()) {
		return true
	}
	refuseUnhandledNumeric(fd, fr)
	return false
}

// enumRejectsZero reports whether the enum rule lists 0 in not_in.
func enumRejectsZero(e *validate.EnumRules) bool {
	for _, n := range e.GetNotIn() {
		if n == 0 {
			return true
		}
	}
	return false
}

// stringRejectsZero reports whether the string rule rejects "": a minimum length, or a
// pattern that does not match it.
func stringRejectsZero(s *validate.StringRules) bool {
	if s == nil {
		return false
	}
	if s.GetMinLen() >= 1 {
		return true
	}
	if p := s.GetPattern(); p != "" {
		if re, err := regexp.Compile(p); err == nil && !re.MatchString("") {
			return true
		}
	}
	return false
}

// int64RejectsZero reports whether the int64 rule has a lower bound above 0.
func int64RejectsZero(i *validate.Int64Rules) bool {
	switch x := i.GetGreaterThan().(type) {
	case *validate.Int64Rules_Gte:
		return x.Gte >= 1
	case *validate.Int64Rules_Gt:
		return x.Gt >= 0
	}
	return false
}

// int32RejectsZero reports whether the int32 rule has a lower bound above 0.
func int32RejectsZero(i *validate.Int32Rules) bool {
	switch x := i.GetGreaterThan().(type) {
	case *validate.Int32Rules_Gte:
		return x.Gte >= 1
	case *validate.Int32Rules_Gt:
		return x.Gt >= 0
	}
	return false
}

// refuseUnhandledNumeric stops the run on a numeric rule that zeroRejected does not evaluate.
// Only int64 and int32 numeric rules are evaluated above (Quota.limit,
// the fora.admin.v1 setters). A rule of another numeric kind would fall through as
// "zero is valid" — the field would not be marked required and the generated
// clients would accept an omission the Go server rejects. Fail instead of silently
// under-marking.
func refuseUnhandledNumeric(fd protoreflect.FieldDescriptor, fr *validate.FieldRules) {
	if hasUnsignedRule(fr) || hasFixedRule(fr) || fr.GetFloat() != nil || fr.GetDouble() != nil {
		panic(
			fmt.Sprintf(
				"requiredgen: unhandled numeric rule on field %s (kind %s) — extend zeroRejected to evaluate it",
				fd.FullName(),
				fd.Kind(),
			),
		)
	}
}

// hasUnsignedRule reports whether fr carries a rule of an unsigned or zigzag integer kind.
func hasUnsignedRule(fr *validate.FieldRules) bool {
	return fr.GetUint64() != nil || fr.GetUint32() != nil || fr.GetSint64() != nil || fr.GetSint32() != nil
}

// hasFixedRule reports whether fr carries a rule of a fixed-width integer kind.
func hasFixedRule(fr *validate.FieldRules) bool {
	return fr.GetFixed64() != nil || fr.GetFixed32() != nil || fr.GetSfixed64() != nil || fr.GetSfixed32() != nil
}
