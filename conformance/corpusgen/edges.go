package main

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	protovalidate "buf.build/go/protovalidate"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// stringSamples are candidate valid strings; the first that matches a field's
// pattern and length bounds becomes the auto-filled value (generic — no per-field
// table). badStrings are candidates that should FAIL a typical token/number/hash
// pattern; the first that the pattern rejects becomes the violating value.
//
// APPEND-ONLY, for a different reason than badStrings: validString returns the
// FIRST entry that matches, so appending cannot change what any existing field
// auto-fills to, and the corpus diff stays additive. Inserting anywhere else can
// silently re-value every field a new earlier entry happens to satisfy.
var stringSamples = []string{"x", "ai-train", "tokens", "accesses", "0", "sha256:" + strings.Repeat("ab", 32), "", "/x"}

// APPEND-ONLY: a badStrings entry's INDEX is baked into the emitted case IDs (see
// stringEdges' pattern#<idx> mutants), so appending keeps existing case IDs stable and
// the byte drift-gate diff purely additive. The trailing four are money-specific
// killers — numbers a naive Decimal would accept (negative / NaN / Infinity / exponent)
// but the decimal-string money pattern rejects; they are the money-value blind spot.
var badStrings = []string{"two words", "1.2.3", "!!bad!!", "\x00ctl\x00", " ", "-5", "NaN", "Infinity", "1E3"}

// patternKillers are bad values chosen FOR A SPECIFIC pattern, keyed by the
// pattern string itself. badStrings is shared with every pattern-ruled field in
// the contract, so widening it to cover one family's shapes would add a mutant
// to money, quota and token fields that has nothing to do with them. This table
// is the narrow alternative: the values only reach the fields whose rule is that
// exact pattern.
//
// APPEND-ONLY per entry, like badStrings: the index is baked into the emitted
// case id (killer#<idx>).
//
// The domain family's entries are the shapes the constraint exists to refuse.
// Scheme and path are the load-bearing pair — a domain value is concatenated
// into a URL a resolver fetches, so smuggling either one in chooses WHAT is
// fetched, not merely from where.
var patternKillers = map[string][]string{
	bareDomainPattern: {
		"https://exchange.example",  // scheme prefix
		"exchange.example/register", // path suffix
		"exchange.example?x=1",      // query suffix
		"user@exchange.example",     // userinfo
		"exchange.example:123456",   // port out of range
		"exchange.example:",         // empty port
		"exchange.example.",         // trailing root dot
		"exchange..example",         // empty label
		"-exchange.example",         // leading hyphen
		"[::1]:443",                 // bracketed IPv6 literal
		"exchange.example:0",        // port 0 names no listening service
		"exchange.example:99999",    // port above 65535
	},
	// The catalog path family: a resource path is concatenated after the
	// domain to form the catalog URI, so a missing leading slash, a query or
	// fragment delimiter, whitespace or a control byte each change WHICH
	// resource the row names rather than merely how it is spelled.
	resourcePathPattern: {
		"x",      // no leading slash
		"/a?b",   // query delimiter
		"/a#b",   // fragment delimiter
		"/a b",   // whitespace
		"/a\x7f", // control byte
	},
}

// resourcePathPattern is the absolute-path shape ResourceEntry.path,
// ResourceRef.path and the deprecated RemoveResourcesRequest.paths carry, quoted from the proto for the same
// reason bareDomainPattern is — and, like it, a drift between this copy and the
// fields is caught by conformance's own descriptor guard, not here. That matters
// more for this one than for a plain constant: the killer table above is keyed by
// the pattern STRING, so a stale key would emit nothing at all rather than
// something wrong.
const resourcePathPattern = `^/[^?#\x00-\x20\x7f]*$`

// bareDomainPattern is the recipient-host shape, quoted from the proto so the
// killer table above can be keyed by it. A drift between this copy and the
// fields is caught by conformance's own descriptor guard, not here.
const bareDomainPattern = `^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*(:(6553[0-5]|655[0-2][0-9]|65[0-4][0-9]{2}|6[0-4][0-9]{3}|[1-5][0-9]{4}|[1-9][0-9]{0,3}))?$`

type edge struct {
	label string
	want  string // the protovalidate rule id this edge must trip (integrity check)
	apply func(m protoreflect.Message)
	valid bool // a POSITIVE edge: Go must ACCEPT it (e.g. "" on a money field). want is unused.
}

func edges(fd protoreflect.FieldDescriptor, fr *validate.FieldRules, sd map[string]proto.Message) []edge {
	var es []edge
	if fr.GetRequired() {
		es = append(es, edge{label: "missing", want: "required", apply: func(m protoreflect.Message) { m.Clear(fd) }})
	}
	if fd.IsList() {
		return append(es, listEdges(fd, fr, sd)...)
	}
	switch fd.Kind() {
	case protoreflect.EnumKind:
		es = append(es, enumEdges(fd, fr.GetEnum())...)
	case protoreflect.StringKind:
		es = append(es, stringEdges(fd, fr.GetString())...)
	case protoreflect.BytesKind:
		es = append(es, bytesEdges(fd, fr.GetBytes())...)
	case protoreflect.Int64Kind:
		if r := fr.GetInt64(); r != nil {
			if _, ok := r.GetGreaterThan().(*validate.Int64Rules_Gte); ok {
				n := r.GetGte() - 1
				es = append(es, edge{label: "below_min", want: "int64.gte", apply: func(m protoreflect.Message) {
					m.Set(fd, protoreflect.ValueOfInt64(n))
				}})
			}
		}
	case protoreflect.Int32Kind:
		if r := fr.GetInt32(); r != nil {
			var lower, upper string
			var lowerMutant, upperMutant int32
			switch x := r.GetGreaterThan().(type) {
			case *validate.Int32Rules_Gte:
				lower, lowerMutant = "gte", x.Gte-1
			case *validate.Int32Rules_Gt:
				lower, lowerMutant = "gt", x.Gt
			}
			switch x := r.GetLessThan().(type) {
			case *validate.Int32Rules_Lt:
				upper, upperMutant = "lt", x.Lt
			case *validate.Int32Rules_Lte:
				upper, upperMutant = "lte", x.Lte+1
			}
			want := numericRuleID("int32", lower, upper)
			if lower != "" {
				n := lowerMutant
				es = append(es, edge{label: "below_min", want: want, apply: func(m protoreflect.Message) {
					m.Set(fd, protoreflect.ValueOfInt32(n))
				}})
			}
			if upper != "" {
				n := upperMutant
				es = append(es, edge{label: "above_max", want: want, apply: func(m protoreflect.Message) {
					m.Set(fd, protoreflect.ValueOfInt32(n))
				}})
			}
		}
	case protoreflect.DoubleKind:
		if r := fr.GetDouble(); r != nil {
			var lower, upper string
			var lowerMutant, upperMutant float64
			switch x := r.GetGreaterThan().(type) {
			case *validate.DoubleRules_Gte:
				lower, lowerMutant = "gte", x.Gte-1
			case *validate.DoubleRules_Gt:
				lower, lowerMutant = "gt", x.Gt
			}
			switch x := r.GetLessThan().(type) {
			case *validate.DoubleRules_Lt:
				upper, upperMutant = "lt", x.Lt
			case *validate.DoubleRules_Lte:
				upper, upperMutant = "lte", x.Lte+1
			}
			want := numericRuleID("double", lower, upper)
			if lower != "" {
				n := lowerMutant
				es = append(es, edge{label: "below_min", want: want, apply: func(m protoreflect.Message) {
					m.Set(fd, protoreflect.ValueOfFloat64(n))
				}})
			}
			if upper != "" {
				n := upperMutant
				es = append(es, edge{label: "above_max", want: want, apply: func(m protoreflect.Message) {
					m.Set(fd, protoreflect.ValueOfFloat64(n))
				}})
			}
		}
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

func stringEdges(fd protoreflect.FieldDescriptor, r *validate.StringRules) []edge {
	var es []edge
	if p := r.GetPattern(); p != "" {
		// One INVALID mutant per badStrings entry the pattern rejects (option A), each
		// keyed by the stable badStrings index so IDs don't shift when the list grows.
		// This is where the money killers reach money fields.
		for _, i := range failingBadStringIdxs(p) {
			bad := badStrings[i]
			es = append(es, edge{
				label: fmt.Sprintf("pattern#%d", i), want: "string.pattern",
				apply: func(m protoreflect.Message) { m.Set(fd, protoreflect.ValueOfString(bad)) },
			})
		}
		// Pattern-specific killers, so a family's own refusal shapes reach the
		// corpus — and therefore the Pydantic and Zod replays — without widening
		// the shared table. Each is asserted to actually fail its pattern, so a
		// stale entry cannot sit here as a silent no-op.
		re := regexp.MustCompile(p)
		for i, bad := range patternKillers[p] {
			if re.MatchString(bad) {
				die(
					"patternKillers[%q][%d] = %q is ACCEPTED by the pattern — it would emit a case asserting the opposite",
					p,
					i,
					bad,
				)
			}
			es = append(es, edge{
				label: fmt.Sprintf("killer#%d", i), want: "string.pattern",
				apply: func(m protoreflect.Message) { m.Set(fd, protoreflect.ValueOfString(bad)) },
			})
		}
		// The empty-string boundary: if the pattern ACCEPTS "" it is a positive case
		// (money — the empty-money blind spot; proves clients accept ""); if it REJECTS "" then
		// the zero value is invalid, so omission must be rejected (pattern-derived
		// required-presence, e.g. Quota.metric) — only meaningful for a non-optional
		// field whose cleared value really is "".
		if regexp.MustCompile(p).MatchString("") {
			es = append(es, edge{
				label: "empty_ok", valid: true,
				apply: func(m protoreflect.Message) { m.Set(fd, protoreflect.ValueOfString("")) },
			})
		} else if !fd.HasPresence() {
			es = append(es, edge{
				label: "missing_empty", want: "string.pattern",
				apply: func(m protoreflect.Message) { m.Clear(fd) },
			})
		}
	}
	if n := r.GetMinLen(); n > 0 {
		s := strings.Repeat("a", int(n)-1)
		es = append(es, edge{
			label: "too_short", want: "string.min_len",
			apply: func(m protoreflect.Message) { m.Set(fd, protoreflect.ValueOfString(s)) },
		})
	}
	if n := r.GetMaxLen(); n > 0 {
		s := strings.Repeat("a", int(n)+1)
		es = append(es, edge{
			label: "too_long", want: "string.max_len",
			apply: func(m protoreflect.Message) { m.Set(fd, protoreflect.ValueOfString(s)) },
		})
	}
	return es
}

// bytesEdges emits the length boundary of a bytes field: exactly max_len bytes is a
// positive edge Go must accept, max_len+1 bytes trips bytes.max_len. The bytes are a
// run of one letter, deliberately not a parseable token, so the corpus proves the wire
// size rule alone and never a format rule.
func bytesEdges(fd protoreflect.FieldDescriptor, r *validate.BytesRules) []edge {
	var es []edge
	if n := r.GetMaxLen(); n > 0 {
		fit := bytes.Repeat([]byte{'a'}, int(n))
		over := bytes.Repeat([]byte{'a'}, int(n)+1)
		es = append(es, edge{
			label: "max_ok", valid: true,
			apply: func(m protoreflect.Message) { m.Set(fd, protoreflect.ValueOfBytes(fit)) },
		})
		es = append(es, edge{
			label: "too_long", want: "bytes.max_len",
			apply: func(m protoreflect.Message) { m.Set(fd, protoreflect.ValueOfBytes(over)) },
		})
	}
	return es
}

// failingBadStringIdxs returns the indices of badStrings the pattern rejects, in order.
// Shared by stringEdges (multi-emit) and listEdges item_pattern (first only), so the two
// call sites stay in lockstep on what "a bad string for this pattern" means.
func failingBadStringIdxs(pattern string) []int {
	re := regexp.MustCompile(pattern)
	var idxs []int
	for i, s := range badStrings {
		if !re.MatchString(s) {
			idxs = append(idxs, i)
		}
	}
	return idxs
}

func listEdges(fd protoreflect.FieldDescriptor, fr *validate.FieldRules, sd map[string]proto.Message) []edge {
	var es []edge
	r := fr.GetRepeated()
	item := itemRules(fr)
	good, err := validItem(fd, item, sd) // a valid item value
	must(err)
	if r != nil && r.GetMaxItems() > 0 {
		n := int(r.GetMaxItems()) + 1
		es = append(es, edge{label: "too_many", want: "repeated.max_items", apply: func(m protoreflect.Message) {
			l := m.Mutable(fd).List()
			for l.Len() < n {
				l.Append(good)
			}
		}})
	}
	if r != nil && r.GetUnique() {
		// The baseline seeds exactly one valid item (setValid), so appending it again
		// yields [x, x]: two items, under any max_items, tripping ONLY repeated.unique.
		// Without this the rule reaches no corpus case, and the Zod/Pydantic parity gate
		// cannot see whether the clients enforce it.
		es = append(es, edge{
			label: "duplicate_item", want: "repeated.unique",
			apply: func(m protoreflect.Message) { m.Mutable(fd).List().Append(good) },
		})
	}
	if item != nil {
		if s := item.GetString(); s != nil {
			if p := s.GetPattern(); p != "" {
				if bad, ok := badString(p); ok {
					es = append(es, edge{
						label: "item_pattern",
						want:  "string.pattern",
						apply: func(m protoreflect.Message) { m.Mutable(fd).List().Append(protoreflect.ValueOfString(bad)) },
					})
				}
				// Pattern-specific killers reach list items too — a repeated
				// domain field admits the same smuggled scheme or path as a
				// singular one, and the acceptance criterion says every field
				// carrying the constraint, not every singular field.
				re := regexp.MustCompile(p)
				for i, bad := range patternKillers[p] {
					if re.MatchString(bad) {
						die("patternKillers[%q][%d] = %q is ACCEPTED by the pattern", p, i, bad)
					}
					es = append(es, edge{
						label: fmt.Sprintf("item_killer#%d", i),
						want:  "string.pattern",
						apply: func(m protoreflect.Message) { m.Mutable(fd).List().Append(protoreflect.ValueOfString(bad)) },
					})
				}
			}
			if n := s.GetMinLen(); n > 0 {
				bad := strings.Repeat("a", int(n)-1)
				es = append(es, edge{
					label: "item_too_short",
					want:  "string.min_len",
					apply: func(m protoreflect.Message) { m.Mutable(fd).List().Append(protoreflect.ValueOfString(bad)) },
				})
			}
			if n := s.GetMaxLen(); n > 0 {
				bad := strings.Repeat("a", int(n)+1)
				es = append(es, edge{
					label: "item_too_long",
					want:  "string.max_len",
					apply: func(m protoreflect.Message) { m.Mutable(fd).List().Append(protoreflect.ValueOfString(bad)) },
				})
			}
		}
	}
	return es
}

// ── rule helpers ─────────────────────────────────────────────────────────────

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
	if fr.GetRequired() {
		return true
	}
	if e := fr.GetEnum(); e != nil && (e.GetDefinedOnly() || len(e.GetNotIn()) > 0) {
		return true
	}
	if s := fr.GetString(); s != nil && (s.GetPattern() != "" || s.GetMinLen() > 0 || s.GetMaxLen() > 0) {
		return true
	}
	if b := fr.GetBytes(); b != nil && b.GetMaxLen() > 0 {
		return true
	}
	if i := fr.GetInt64(); i != nil && i.GetGreaterThan() != nil {
		return true
	}
	if i := fr.GetInt32(); i != nil && (i.GetGreaterThan() != nil || i.GetLessThan() != nil) {
		return true
	}
	if d := fr.GetDouble(); d != nil && (d.GetGreaterThan() != nil || d.GetLessThan() != nil) {
		return true
	}
	if r := fr.GetRepeated(); r != nil {
		if r.GetMaxItems() > 0 || r.GetMinItems() > 0 || r.GetUnique() {
			return true
		}
		if it := r.GetItems(); it != nil && it.GetString().GetPattern() != "" {
			return true
		}
	}
	return false
}

// badString returns the FIRST badStrings entry the pattern rejects — the single-emit
// form used for list items (multi-emit belongs to scalar stringEdges only, so list
// edges don't amplify). Shares failingBadStringIdxs so both sites agree on "bad".
func badString(pattern string) (string, bool) {
	if idxs := failingBadStringIdxs(pattern); len(idxs) > 0 {
		return badStrings[idxs[0]], true
	}
	return "", false
}
