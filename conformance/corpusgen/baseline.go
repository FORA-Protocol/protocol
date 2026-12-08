package main

import (
	"fmt"
	"regexp"
	"strings"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func baseline(md protoreflect.MessageDescriptor, sd map[string]proto.Message) (protoreflect.Message, error) {
	var m protoreflect.Message
	if s, ok := sd[string(md.Name())]; ok {
		m = proto.Clone(s).ProtoReflect()
	} else {
		mt, err := protoregistry.GlobalTypes.FindMessageByName(md.FullName())
		if err != nil {
			return nil, err
		}
		m = mt.New()
		for i := 0; i < md.Fields().Len(); i++ {
			fd := md.Fields().Get(i)
			fr := rules(fd)
			if fr == nil || !hasConstraint(fr) {
				continue
			}
			if err := setValid(m, fd, fr, sd); err != nil {
				return nil, fmt.Errorf("field %s: %w", fd.Name(), err)
			}
		}
	}
	enrichWKT(m)
	return m, nil
}

// enrichWKT populates any direct Timestamp/Duration field on the baseline so the
// canonical round-trip test exercises those proto-JSON encodings. Singular,
// non-repeated, top-level fields only — enough to cover the corpus messages that
// carry them; deeper nesting is not currently exercised.
func enrichWKT(m protoreflect.Message) {
	fds := m.Descriptor().Fields()
	for i := 0; i < fds.Len(); i++ {
		fd := fds.Get(i)
		if fd.Kind() != protoreflect.MessageKind || fd.IsList() || fd.IsMap() {
			continue
		}
		switch fd.Message().FullName() {
		case "google.protobuf.Timestamp":
			m.Set(fd, protoreflect.ValueOfMessage(timestamppb.New(fixedTime).ProtoReflect()))
		case "google.protobuf.Duration":
			m.Set(fd, protoreflect.ValueOfMessage(durationpb.New(fixedDur).ProtoReflect()))
		}
	}
}

// validItem builds ONE valid element for a repeated field. Scalar items come
// straight from validScalar; a message item is built the same way a top-level
// baseline is — from its seed when one exists, otherwise auto-filled — because
// validScalar deliberately returns an unset Value for MessageKind and appending
// that to a list panics.
//
// It auto-fills where setValid's singular-message branch instead demands a seed.
// The split is deliberate: a singular message field is usually a required
// sub-message whose validity depends on cross-field CEL that auto-fill cannot
// satisfy (the reason seeds exist at all), whereas a repeated element only has
// to clear its own field rules, which auto-fill does handle. A repeated element
// that needs more can still be seeded — the seed map is consulted first.
//
// Recursion terminates on the seed map or on a message whose constrained fields
// are all scalar. The contract has no message cycle; if one is ever introduced
// without a seed this recurses until the stack overflows, which is loud but
// unhelpful — seed the cycle's entry point.
func validItem(
	fd protoreflect.FieldDescriptor,
	item *validate.FieldRules,
	sd map[string]proto.Message,
) (protoreflect.Value, error) {
	if fd.Kind() != protoreflect.MessageKind {
		return validScalar(fd, item)
	}
	sub, err := baseline(fd.Message(), sd)
	if err != nil {
		return protoreflect.Value{}, fmt.Errorf("repeated message item %s: %w", fd.Message().Name(), err)
	}
	return protoreflect.ValueOfMessage(sub), nil
}

func setValid(
	m protoreflect.Message,
	fd protoreflect.FieldDescriptor,
	fr *validate.FieldRules,
	sd map[string]proto.Message,
) error {
	if fd.IsList() {
		v, err := validItem(fd, itemRules(fr), sd)
		if err != nil {
			return err
		}
		m.Mutable(fd).List().Append(v)
		return nil
	}
	v, err := validScalar(fd, fr)
	if err != nil {
		return err
	}
	if fd.Kind() == protoreflect.MessageKind {
		s, ok := sd[string(fd.Message().Name())]
		if !ok {
			return fmt.Errorf("required message field needs a seed for %s", fd.Message().Name())
		}
		m.Set(fd, protoreflect.ValueOfMessage(proto.Clone(s).ProtoReflect()))
		return nil
	}
	m.Set(fd, v)
	return nil
}

// validScalar returns a valid value for fd given its rules (enum→first allowed,
// string→first sample matching pattern+length, int64/int32/double→their lower
// bound, else zero).
func validScalar(fd protoreflect.FieldDescriptor, fr *validate.FieldRules) (protoreflect.Value, error) {
	switch fd.Kind() {
	case protoreflect.EnumKind:
		return protoreflect.ValueOfEnum(firstAllowedEnum(fd.Enum(), fr.GetEnum())), nil
	case protoreflect.StringKind:
		s, ok := validString(fr.GetString())
		if !ok {
			return protoreflect.Value{}, fmt.Errorf("no sample string matches the pattern/length")
		}
		return protoreflect.ValueOfString(s), nil
	case protoreflect.Int64Kind:
		return protoreflect.ValueOfInt64(gte(fr.GetInt64())), nil
	case protoreflect.Int32Kind:
		return protoreflect.ValueOfInt32(lowerBound32(fr.GetInt32())), nil
	case protoreflect.DoubleKind:
		return protoreflect.ValueOfFloat64(lowerBoundDouble(fr.GetDouble())), nil
	case protoreflect.BytesKind:
		return protoreflect.ValueOfBytes(nil), nil // the contract's bytes rules only bound length from above
	case protoreflect.MessageKind:
		return protoreflect.Value{}, nil // handled by caller via seed
	}
	return protoreflect.Value{}, fmt.Errorf("unhandled kind %s", fd.Kind())
}

// lowerBound32 is the smallest value r admits from below, or 0 when r sets no lower bound.
func lowerBound32(r *validate.Int32Rules) int32 {
	switch x := r.GetGreaterThan().(type) {
	case *validate.Int32Rules_Gte:
		return x.Gte
	case *validate.Int32Rules_Gt:
		return x.Gt + 1
	}
	return 0
}

// lowerBoundDouble is the value just inside the lower bound of r, or 0 when r sets none.
func lowerBoundDouble(r *validate.DoubleRules) float64 {
	switch x := r.GetGreaterThan().(type) {
	case *validate.DoubleRules_Gte:
		return x.Gte
	case *validate.DoubleRules_Gt:
		return x.Gt + 1
	}
	return 0
}

// ── edges (boundary-violating mutants) ───────────────────────────────────────

func firstAllowedEnum(ed protoreflect.EnumDescriptor, r *validate.EnumRules) protoreflect.EnumNumber {
	notIn := map[int32]bool{}
	for _, n := range r.GetNotIn() {
		notIn[n] = true
	}
	vs := ed.Values()
	for i := 0; i < vs.Len(); i++ {
		num := vs.Get(i).Number()
		name := string(vs.Get(i).Name())
		if notIn[int32(num)] || strings.HasSuffix(name, "_UNSPECIFIED") {
			continue
		}
		return num
	}
	return 0
}

func undefinedEnum(ed protoreflect.EnumDescriptor) protoreflect.EnumNumber {
	max := int32(0)
	vs := ed.Values()
	for i := 0; i < vs.Len(); i++ {
		if int32(vs.Get(i).Number()) > max {
			max = int32(vs.Get(i).Number())
		}
	}
	return protoreflect.EnumNumber(max + 1)
}

func validString(r *validate.StringRules) (string, bool) {
	var re *regexp.Regexp
	if r != nil && r.GetPattern() != "" {
		re = regexp.MustCompile(r.GetPattern())
	}
	for _, s := range stringSamples {
		if (re == nil || re.MatchString(s)) && fitsLength(s, r.GetMinLen(), r.GetMaxLen()) {
			return s, true
		}
	}
	return "", false
}

// fitsLength reports whether s is at least min and at most max long; a bound of 0 is unset.
func fitsLength(s string, min, max uint64) bool {
	n := uint64(len(s))
	return (min == 0 || n >= min) && (max == 0 || n <= max)
}

func gte(r *validate.Int64Rules) int64 {
	if r == nil {
		return 0
	}
	if x, ok := r.GetGreaterThan().(*validate.Int64Rules_Gte); ok {
		return x.Gte
	}
	return 0
}

// ── output / misc ────────────────────────────────────────────────────────────
