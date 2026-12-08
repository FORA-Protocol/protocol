package main

import (
	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	protovalidate "buf.build/go/protovalidate"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func rules(fd protoreflect.FieldDescriptor) *validate.FieldRules {
	fr, err := protovalidate.ResolveFieldRules(fd)
	if err != nil {
		return nil
	}
	return fr
}

// itemRules is the per-item FieldRules of a repeated field (repeated.items).
func itemRules(fr *validate.FieldRules) *validate.FieldRules { return fr.GetRepeated().GetItems() }

// hasConstraint reports whether fr carries a FIELD-level rule we generate edges
// for. CEL-only (cross-field) field rules are excluded — they are not client-
// enforceable and belong to the server.
func hasConstraint(fr *validate.FieldRules) bool {
	for _, carries := range constraintKinds {
		if carries(fr) {
			return true
		}
	}
	return false
}

// constraintKinds each tell whether a field rule carries one kind of constraint.
var constraintKinds = []func(*validate.FieldRules) bool{
	func(fr *validate.FieldRules) bool { return fr.GetRequired() },
	func(fr *validate.FieldRules) bool {
		e := fr.GetEnum()
		return e != nil && (e.GetDefinedOnly() || len(e.GetNotIn()) > 0)
	},
	func(fr *validate.FieldRules) bool {
		s := fr.GetString()
		return s != nil && (s.GetPattern() != "" || s.GetMinLen() > 0 || s.GetMaxLen() > 0)
	},
	func(fr *validate.FieldRules) bool { return fr.GetBytes().GetMaxLen() > 0 },
	func(fr *validate.FieldRules) bool { return fr.GetInt64().GetGreaterThan() != nil },
	func(fr *validate.FieldRules) bool {
		i := fr.GetInt32()
		return i.GetGreaterThan() != nil || i.GetLessThan() != nil
	},
	func(fr *validate.FieldRules) bool {
		d := fr.GetDouble()
		return d.GetGreaterThan() != nil || d.GetLessThan() != nil
	},
	func(fr *validate.FieldRules) bool {
		r := fr.GetRepeated()
		return r.GetMaxItems() > 0 || r.GetMinItems() > 0 || r.GetUnique() ||
			r.GetItems().GetString().GetPattern() != ""
	},
}
