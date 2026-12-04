package main

import (
	"strings"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// listEdges are the edges of a repeated field: its item count, its uniqueness and the rules
// of its string items.
func listEdges(fd protoreflect.FieldDescriptor, fr *validate.FieldRules, sd map[string]proto.Message) []edge {
	r := fr.GetRepeated()
	item := itemRules(fr)
	good, err := validItem(fd, item, sd) // a valid item value
	must(err)
	var es []edge
	if r.GetMaxItems() > 0 {
		n := ruleLength(r.GetMaxItems()) + 1
		es = append(es, edge{label: "too_many", want: "repeated.max_items", apply: func(m protoreflect.Message) {
			l := m.Mutable(fd).List()
			for l.Len() < n {
				l.Append(good)
			}
		}})
	}
	if r.GetUnique() {
		// The baseline seeds exactly one valid item (setValid), so appending it again
		// yields [x, x]: two items, under any max_items, tripping ONLY repeated.unique.
		// Without this the rule reaches no corpus case, and the Zod/Pydantic parity gate
		// cannot see whether the clients enforce it.
		es = append(es, edge{label: "duplicate_item", want: "repeated.unique", apply: appendItem(fd, good)})
	}
	return append(es, itemStringEdges(fd, item.GetString())...)
}

// itemStringEdges are the edges of the string rules of a repeated field's items.
func itemStringEdges(fd protoreflect.FieldDescriptor, s *validate.StringRules) []edge {
	var es []edge
	if p := s.GetPattern(); p != "" {
		if bad, ok := badString(p); ok {
			es = append(es, edge{
				label: "item_pattern", want: "string.pattern",
				apply: appendItem(fd, protoreflect.ValueOfString(bad)),
			})
		}
		// Pattern-specific killers reach list items too — a repeated
		// domain field admits the same smuggled scheme or path as a
		// singular one, and the acceptance criterion says every field
		// carrying the constraint, not every singular field.
		es = append(es, killerEdges(p, "item_killer", func(bad string) func(protoreflect.Message) {
			return appendItem(fd, protoreflect.ValueOfString(bad))
		})...)
	}
	if n := s.GetMinLen(); n > 0 {
		short := strings.Repeat("a", ruleLength(n)-1)
		es = append(es, edge{
			label: "item_too_short", want: "string.min_len",
			apply: appendItem(fd, protoreflect.ValueOfString(short)),
		})
	}
	if n := s.GetMaxLen(); n > 0 {
		long := strings.Repeat("a", ruleLength(n)+1)
		es = append(es, edge{
			label: "item_too_long", want: "string.max_len",
			apply: appendItem(fd, protoreflect.ValueOfString(long)),
		})
	}
	return es
}
