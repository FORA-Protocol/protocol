// Command corpusgen emits the cross-language validation corpus: for every
// message field that carries a protovalidate field rule, a valid baseline plus
// boundary-violating mutants (one per constraint), each rendered as proto-JSON
// with Go protovalidate's verdict recorded as the oracle.
//
// The corpus is the single, generated source the Python (Pydantic) and TS (Zod)
// parity tests consume — no rule is restated by hand. Go protovalidate is the
// requirement's only executable form, so its verdict defines each case. Scope is
// FIELD-level rules only: cross-field message CEL is server-authoritative and not
// represented here (a field mutant may incidentally also trip a message CEL — that
// is fine; the field-level violation is what the clients are expected to catch).
//
// Determinism: cases are emitted in a stable order so the committed corpus is a
// byte-exact, drift-gated artifact (regenerate: go run ./conformance/corpusgen).
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	protovalidate "buf.build/go/protovalidate"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/FORA-Protocol/protocol/conformance"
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

	var cases []Case
	conformance.EachMessage(func(md protoreflect.MessageDescriptor) {
		var constrained []protoreflect.FieldDescriptor
		for i := 0; i < md.Fields().Len(); i++ {
			fd := md.Fields().Get(i)
			if fr := rules(fd); fr != nil && hasConstraint(fr) {
				constrained = append(constrained, fd)
			}
		}
		if len(constrained) == 0 {
			return
		}
		short := string(md.Name())
		base, err := baseline(md, sd)
		if err != nil {
			die("baseline %s: %v", short, err)
		}
		if verr := v.Validate(base.Interface()); verr != nil {
			die("baseline %s is not valid (add/fix a seed): %v", short, verr)
		}
		cases = append(cases, mkCase(short+"/valid", short, base.Interface(), true, nil, v))

		for _, fd := range constrained {
			for _, e := range edges(fd, rules(fd), sd) {
				m := proto.Clone(base.Interface()).ProtoReflect()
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
					cases = append(cases, mkCase(id, short, m.Interface(), true, nil, v))
					continue
				}
				if verr == nil {
					die("mutant %s.%s/%s did not violate any rule — edge is wrong", short, fd.Name(), e.label)
				}
				if !contains(ids, e.want) {
					die("mutant %s.%s/%s expected rule %q, got %v", short, fd.Name(), e.label, e.want, ids)
				}
				cases = append(cases, mkCase(id, short, m.Interface(), false, ids, v))
			}
		}
	})

	sort.Slice(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
	out, err := json.MarshalIndent(cases, "", "  ")
	must(err)
	must(os.WriteFile("conformance/corpus/cases.json", append(out, '\n'), 0o644))
	fmt.Printf("wrote %d cases -> conformance/corpus/cases.json\n", len(cases))

	writeCrossField(v)
}

func mkCase(id, short string, m proto.Message, valid bool, ids []string, _ protovalidate.Validator) Case {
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
	verr, ok := err.(*protovalidate.ValidationError)
	if !ok {
		return nil
	}
	var ids []string
	for _, vi := range verr.Violations {
		ids = append(ids, vi.Proto.GetRuleId())
	}
	return ids
}

func contains(xs []string, x string) bool {
	for _, s := range xs {
		if s == x {
			return true
		}
	}
	return false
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
