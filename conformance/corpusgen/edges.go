package main

import (
	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// edge is one boundary of a field's rules: a value to set, and the verdict Go must give it.
type edge struct {
	label string
	want  string // the protovalidate rule id this edge must trip (integrity check)
	apply func(m protoreflect.Message)
	valid bool // a POSITIVE edge: Go must ACCEPT it (e.g. "" on a money field). want is unused.
}

// setValue is the edge action that sets fd to v.
func setValue(fd protoreflect.FieldDescriptor, v protoreflect.Value) func(protoreflect.Message) {
	return func(m protoreflect.Message) { m.Set(fd, v) }
}

// appendItem is the edge action that appends v to the repeated field fd.
func appendItem(fd protoreflect.FieldDescriptor, v protoreflect.Value) func(protoreflect.Message) {
	return func(m protoreflect.Message) { m.Mutable(fd).List().Append(v) }
}

// clearField is the edge action that unsets fd.
func clearField(fd protoreflect.FieldDescriptor) func(protoreflect.Message) {
	return func(m protoreflect.Message) { m.Clear(fd) }
}

func edges(fd protoreflect.FieldDescriptor, fr *validate.FieldRules, sd map[string]proto.Message) []edge {
	var es []edge
	if fr.GetRequired() {
		es = append(es, edge{label: "missing", want: "required", apply: clearField(fd)})
	}
	if fd.IsList() {
		return append(es, listEdges(fd, fr, sd)...)
	}
	return append(es, scalarEdges(fd, fr)...)
}

// scalarEdges are the edges of a singular field, by the kind of its value.
func scalarEdges(fd protoreflect.FieldDescriptor, fr *validate.FieldRules) []edge {
	switch fd.Kind() {
	case protoreflect.EnumKind:
		return enumEdges(fd, fr.GetEnum())
	case protoreflect.StringKind:
		return stringEdges(fd, fr.GetString())
	case protoreflect.BytesKind:
		return bytesEdges(fd, fr.GetBytes())
	case protoreflect.Int64Kind:
		return int64Edges(fd, fr.GetInt64())
	case protoreflect.Int32Kind:
		if r := fr.GetInt32(); r != nil {
			return boundEdges(fd, "int32", int32Bounds(r), protoreflect.ValueOfInt32)
		}
	case protoreflect.DoubleKind:
		if r := fr.GetDouble(); r != nil {
			return boundEdges(fd, "double", doubleBounds(r), protoreflect.ValueOfFloat64)
		}
	}
	return nil
}

// int64Edges is the below-minimum edge of an int64 field with a gte rule.
func int64Edges(fd protoreflect.FieldDescriptor, r *validate.Int64Rules) []edge {
	if _, ok := r.GetGreaterThan().(*validate.Int64Rules_Gte); !ok {
		return nil
	}
	return []edge{{
		label: "below_min", want: "int64.gte",
		apply: setValue(fd, protoreflect.ValueOfInt64(r.GetGte()-1)),
	}}
}

// bounds are the two sides of a numeric range rule: the name of each bound that is set, and
// the value just outside it. A side whose name is empty is not set.
type bounds[T int32 | float64] struct {
	lower, upper             string
	lowerMutant, upperMutant T
}

func int32Bounds(r *validate.Int32Rules) bounds[int32] {
	var b bounds[int32]
	switch x := r.GetGreaterThan().(type) {
	case *validate.Int32Rules_Gte:
		b.lower, b.lowerMutant = "gte", x.Gte-1
	case *validate.Int32Rules_Gt:
		b.lower, b.lowerMutant = "gt", x.Gt
	}
	switch x := r.GetLessThan().(type) {
	case *validate.Int32Rules_Lt:
		b.upper, b.upperMutant = "lt", x.Lt
	case *validate.Int32Rules_Lte:
		b.upper, b.upperMutant = "lte", x.Lte+1
	}
	return b
}

func doubleBounds(r *validate.DoubleRules) bounds[float64] {
	var b bounds[float64]
	switch x := r.GetGreaterThan().(type) {
	case *validate.DoubleRules_Gte:
		b.lower, b.lowerMutant = "gte", x.Gte-1
	case *validate.DoubleRules_Gt:
		b.lower, b.lowerMutant = "gt", x.Gt
	}
	switch x := r.GetLessThan().(type) {
	case *validate.DoubleRules_Lt:
		b.upper, b.upperMutant = "lt", x.Lt
	case *validate.DoubleRules_Lte:
		b.upper, b.upperMutant = "lte", x.Lte+1
	}
	return b
}

// boundEdges is one edge outside each bound of a numeric range rule.
func boundEdges[T int32 | float64](
	fd protoreflect.FieldDescriptor,
	kind string,
	b bounds[T],
	valueOf func(T) protoreflect.Value,
) []edge {
	var es []edge
	want := numericRuleID(kind, b.lower, b.upper)
	if b.lower != "" {
		es = append(es, edge{label: "below_min", want: want, apply: setValue(fd, valueOf(b.lowerMutant))})
	}
	if b.upper != "" {
		es = append(es, edge{label: "above_max", want: want, apply: setValue(fd, valueOf(b.upperMutant))})
	}
	return es
}

// numericRuleID is the protovalidate rule id a scalar bound violation reports.
// With both bounds set, protovalidate checks the range as ONE rule whose id
// joins the two bound names (e.g. int32.gte_lt) — both boundary mutants trip
// that combined id; with a single bound, the id is just that bound's name.
func numericRuleID(kind, lower, upper string) string {
	switch {
	case lower != "" && upper != "":
		return kind + "." + lower + "_" + upper
	case lower != "":
		return kind + "." + lower
	default:
		return kind + "." + upper
	}
}

func enumEdges(fd protoreflect.FieldDescriptor, r *validate.EnumRules) []edge {
	var es []edge
	for _, n := range r.GetNotIn() {
		nn := protoreflect.EnumNumber(n)
		es = append(es, edge{label: "not_in", want: "enum.not_in", apply: func(m protoreflect.Message) {
			m.Set(fd, protoreflect.ValueOfEnum(nn))
		}})
	}
	// A presence-tracked (proto3 optional) enum that rejects its zero via not_in
	// still ACCEPTS omission: protovalidate skips an unset optional field's rule,
	// so the cleared value is valid — the common ingest case where a publisher
	// omits the hint. Gated on BOTH a not_in rule AND presence (the non-trivial
	// pairing), so it fires only for a field that rejects its zero yet may be
	// absent — today just ResourceEntry.resource_mutability — pinning
	// omitted-is-valid across all three runners.
	if len(r.GetNotIn()) > 0 && fd.HasPresence() {
		es = append(es, edge{
			label: "unset_valid", valid: true,
			apply: func(m protoreflect.Message) { m.Clear(fd) },
		})
	}
	// Only when defined_only is set does Go reject an undefined number. With
	// not_in:[0] alone, proto's open-enum forward-compat lets an unknown value
	// through server-side (a newer peer's value), so no edge here.
	if r.GetDefinedOnly() {
		undef := undefinedEnum(fd.Enum())
		es = append(es, edge{label: "undefined", want: "enum.defined_only", apply: func(m protoreflect.Message) {
			m.Set(fd, protoreflect.ValueOfEnum(undef))
		}})
	}
	return es
}
