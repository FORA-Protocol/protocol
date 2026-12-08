// Command corpusgen emits the cross-language validation corpus: for every
// message field that carries a protovalidate field rule, a valid baseline plus
// boundary-violating mutants (one per constraint), each rendered as proto-JSON
// with Go protovalidate's verdict recorded as the oracle.
//
// The corpus is the single, generated source the Python (Pydantic) and TS (Zod)
// parity tests consume — no rule is restated by hand. Go protovalidate is the
// requirement's only executable form, so its verdict defines each case. Scope is
// FIELD-level rules only: cross-field message CEL is server-authoritative and has its
// own corpus, crossfield.json.
//
// Every mutant carries ONE fault. It is emitted only when protovalidate reports
// exactly the rule it targets, and the run fails on a mutant that trips any other
// rule beside it, field rule or message CEL (requireOneFault). The replays compare
// only the verdict, so a row that two checks refuse still passes when a port drops
// one of them, and that row tests neither check.
//
// Determinism: cases are emitted in a stable order so the committed corpus is a
// byte-exact, drift-gated artifact (regenerate: go run ./conformance/corpusgen).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	protovalidate "buf.build/go/protovalidate"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/FORA-Protocol/protocol/conformance"
	"github.com/FORA-Protocol/protocol/conformance/genio"
)

// Fixed well-known-type values so the canonical proto-JSON round-trip test
// (TestCanonicalRoundTrip) actually exercises Timestamp (RFC 3339) and Duration
// encodings — the proto-JSON forms most likely to diverge across languages. Fixed,
// not time.Now(), so the corpus stays deterministic for the drift gate.
var (
	fixedTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	fixedDur  = 90 * time.Second
)

// Case is one corpus entry. Valid==true is a baseline; Valid==false is a mutant
// whose Rules are the protovalidate rule ids Go reported (the oracle verdict).
type Case struct {
	ID      string          `json:"id"`
	Message string          `json:"message"` // short proto message name (== generated class/schema name)
	Valid   bool            `json:"valid"`
	Rules   []string        `json:"rules,omitempty"`
	JSON    json.RawMessage `json:"json"`
}

func main() {
	v, err := protovalidate.New()
	must(err)
	sd := seeds()

	// The corpus keys messages by bare short name (Case.Message == the generated
	// class/schema name), so bare names MUST stay unique across the contract packages.
	if err := conformance.AssertUniqueBareNames(); err != nil {
		die("%v", err)
	}

	cases := fieldCases(v, sd)
	sort.Slice(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
	must(genio.WriteJSON("conformance/corpus/cases.json", cases))
	fmt.Printf("wrote %d cases -> conformance/corpus/cases.json\n", len(cases))

	writeCrossField(v)
}

// fieldCases is the valid baseline and the edges of every message that has a field rule.
func fieldCases(v protovalidate.Validator, sd map[string]proto.Message) []Case {
	var cases []Case
	conformance.EachMessage(func(md protoreflect.MessageDescriptor) {
		cases = append(cases, messageCases(v, sd, md)...)
	})
	return cases
}

// constrainedFields are the fields of md that carry at least one field rule.
func constrainedFields(md protoreflect.MessageDescriptor) []protoreflect.FieldDescriptor {
	var constrained []protoreflect.FieldDescriptor
	for i := 0; i < md.Fields().Len(); i++ {
		fd := md.Fields().Get(i)
		if fr := rules(fd); fr != nil && hasConstraint(fr) {
			constrained = append(constrained, fd)
		}
	}
	return constrained
}

// messageCases is the valid baseline of one message and one case per edge of each of its
// constrained fields; a message with no field rule has none.
func messageCases(v protovalidate.Validator, sd map[string]proto.Message, md protoreflect.MessageDescriptor) []Case {
	constrained := constrainedFields(md)
	if len(constrained) == 0 {
		return nil
	}
	short := string(md.Name())
	base, err := baseline(md, sd)
	if err != nil {
		die("baseline %s: %v", short, err)
	}
	if verr := v.Validate(base.Interface()); verr != nil {
		die("baseline %s is not valid (add/fix a seed): %v", short, verr)
	}
	cases := []Case{mkCase(short+"/valid", short, base.Interface(), true, nil)}
	for _, fd := range constrained {
		fb := fieldBase(v, base, fd)
		for _, e := range edges(fd, rules(fd), sd) {
			cases = append(cases, edgeCase(v, fb.Interface(), short, fd, e))
		}
	}
	return cases
}

// edgeCase applies one edge to a copy of the baseline and records Go's verdict, which has to
// be the one the edge was written for.
func edgeCase(
	v protovalidate.Validator,
	base proto.Message,
	short string,
	fd protoreflect.FieldDescriptor,
	e edge,
) Case {
	m := proto.Clone(base).ProtoReflect()
	e.apply(m)
	verr := v.Validate(m.Interface())
	ids := ruleIDs(verr)
	id := fmt.Sprintf("%s/%s/%s", short, fd.Name(), e.label)
	if e.valid {
		// Positive edge: Go must accept it. Proves the ACCEPT boundary
		// (e.g. money "") the negative-only mutants never exercise.
		if verr != nil {
			die("positive edge %s expected valid, got %v", id, ids)
		}
		return mkCase(id, short, m.Interface(), true, nil)
	}
	if verr == nil {
		die("mutant %s.%s/%s did not violate any rule — edge is wrong", short, fd.Name(), e.label)
	}
	requireOneFault(id, e.want, ids)
	return mkCase(id, short, m.Interface(), false, ids)
}

// CrossFieldCase is one cross-field mutant of crossfield.json: a message that breaks the
// message-level rules in Rules, so the contract refuses it (Outcome "refused:validation_failed").
type CrossFieldCase struct {
	ID      string          `json:"id"`
	Message string          `json:"message"` // short proto message name (== generated class/schema name)
	Outcome string          `json:"outcome"`
	Rules   []string        `json:"rules"`
	JSON    json.RawMessage `json:"json"`
}

func mkCrossFieldCase(id, short string, m proto.Message, ids []string) CrossFieldCase {
	c := mkCase(id, short, m, false, ids)
	return CrossFieldCase{ID: c.ID, Message: c.Message, Outcome: "refused:validation_failed", Rules: c.Rules, JSON: c.JSON}
}

func mkCase(id, short string, m proto.Message, valid bool, ids []string) Case {
	b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(m)
	must(err)
	// re-indent to canonical form so the committed corpus is stable
	var v any
	must(json.Unmarshal(b, &v))
	canon, err := json.Marshal(v)
	must(err)
	sort.Strings(ids)
	return Case{ID: id, Message: short, Valid: valid, Rules: dedupe(ids), JSON: canon}
}

func ruleIDs(err error) []string {
	var verr *protovalidate.ValidationError
	if !errors.As(err, &verr) {
		return nil
	}
	var ids []string
	for _, vi := range verr.Violations {
		ids = append(ids, vi.Proto.GetRuleId())
	}
	return ids
}

func dedupe(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

func must(err error) {
	if err != nil {
		die("%v", err)
	}
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "corpusgen: "+f+"\n", a...)
	os.Exit(1)
}
