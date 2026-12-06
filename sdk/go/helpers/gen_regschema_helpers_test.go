package helpers

import (
	"strconv"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// compileVector is one CompileRegistrationSchema case. The schema is carried as the
// RAW JSON TEXT rather than as a nested object, for two reasons: the size cap is
// defined over the bytes as served, so a corpus that re-encoded the schema could not
// state the boundary case at all; and a port reads the same bytes this face read.
type compileVector struct {
	Name   string `json:"name"`
	Schema string `json:"schema"`
	// SchemaB64 carries the input as base64 when it is not expressible as a JSON
	// string — invalid UTF-8. Exactly one of Schema and SchemaB64 is set; a replay
	// prefers SchemaB64 when present and UTF-8-encodes Schema otherwise.
	SchemaB64 string `json:"schema_b64,omitempty"`
	// Outcome is "accepted", or "refused:" and the verdict token that refuses the schema.
	Outcome string `json:"outcome"`
}

// validateVector is one Validate case. Paths and Keywords run in parallel: entry i
// of one belongs with entry i of the other, in the deterministic order the face
// emits. An empty Paths list means the payload conforms.
type validateVector struct {
	Name   string         `json:"name"`
	Schema string         `json:"schema"`
	Data   map[string]any `json:"data"`
	// Outcome is "accepted" when the payload conforms, else "refused:invalid_registration_data".
	Outcome  string   `json:"outcome"`
	Paths    []string `json:"expected_paths"`
	Keywords []string `json:"expected_keywords"`
}

// patternVector is one IsSafeSchemaPattern case, recorded separately from the
// compile cases so the alphabet rule is testable on its own. A port that only
// replayed whole schemas would have to guess which construct tripped a refusal.
type patternVector struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
	Safe    bool   `json:"safe"`
	// Outcome is always "accepted": the operation refuses no row of this list.
	Outcome string `json:"outcome"`
}

// regDataVector is one CheckRegistrationData case: a submitted payload and the bound
// it does or does not break. The payload is carried as decoded JSON rather than as
// text, because the rule is defined over the payload's CANONICAL encoding and a port
// that replayed raw text would be testing its own JSON parser instead.
type regDataVector struct {
	Name string         `json:"name"`
	Data map[string]any `json:"data"`
	// Outcome is "accepted", or "refused:" and the verdict token that refuses the payload.
	Outcome string `json:"outcome"`
}

// verdictOutcome is the corpus outcome of a verdict token: "accepted", or "refused:" and the
// token, which is the reason the verdict gives.
func verdictOutcome(verdict string) string {
	if verdict == "accepted" {
		return vectorio.Accepted
	}
	return vectorio.Outcome(verdict)
}

// objectSchema wraps a property schema in the object shape a registration schema
// actually has, so the cases read like documents an Exchange would publish.
func objectSchema(inner string) string {
	return `{"type":"object","properties":{"vat_id":` + inner + `}}`
}

// schemaOfBytes builds a valid schema whose raw length is exactly n bytes, by
// padding a description. It is how both sides of the size bound are stated as
// boundary cases rather than as "something big".
func schemaOfBytes(t *testing.T, n int) string {
	t.Helper()
	const prefix = `{"type":"object","description":"`
	const suffix = `"}`
	pad := n - len(prefix) - len(suffix)
	if pad < 0 {
		t.Fatalf("cannot build a %d-byte schema: the envelope alone is %d", n, len(prefix)+len(suffix))
	}
	return prefix + strings.Repeat("x", pad) + suffix
}

// nestedSchema builds a valid schema whose document nests to EXACTLY depth JSON
// containers. `not` is used because it takes a subschema directly, so each level is
// one container and the boundary can be hit on the nose — `allOf` would add an
// array per level and could only produce odd depths, leaving the "exactly at the
// cap" case a level short of the cap it claims to test.
func nestedSchema(depth int) string {
	var b strings.Builder
	for i := 0; i < depth-1; i++ {
		b.WriteString(`{"not":`)
	}
	b.WriteString(`{}`)
	for i := 0; i < depth-1; i++ {
		b.WriteString(`}`)
	}
	return b.String()
}

// branchBlowupSchema builds a schema whose DOCUMENT is small and shallow and whose
// evaluation cost is 2^n. It is the shape the size and depth caps do not see: at
// n=24 it is 1,675 bytes, five containers deep, and took 27 seconds to check a
// two-member payload before the work bound existed.
func branchBlowupSchema(n int) string {
	var b strings.Builder
	b.WriteString(`{"$defs":{`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		next := `{"type":"string"}`
		if i+1 < n {
			next = `{"$ref":"#/$defs/d` + strconv.Itoa(i+1) + `"}`
		}
		b.WriteString(`"d` + strconv.Itoa(i) + `":{"anyOf":[` + next + `,` + next + `]}`)
	}
	b.WriteString(`},"$ref":"#/$defs/d0"}`)
	return b.String()
}

// matchVector is one MATCHING case: does this pattern accept this string?
//
// This dimension exists because its absence is what let a whole class of divergence
// ship. The other three record which schemas are ADMITTED; none of them records what
// an admitted schema then MATCHES, and that is precisely where the three engines
// disagreed — silently, with every suite green. `^abc$` against "abc\n" and `^\d+$`
// against Arabic-Indic digits both conformed in one port and violated in the other
// two, including the VAT pattern this corpus itself publishes as realistic.
type matchVector struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
	Value   string `json:"value"`
	Matches bool   `json:"matches"`
	// Outcome is always "accepted": the operation refuses no row of this list.
	Outcome string `json:"outcome"`
}

// regDataVerdictVocabulary is every token the payload check can answer with, recorded
// for the same reason as the schema vocabulary: a port that grew or lost one is caught
// by comparing the list rather than by whichever cases happen to exercise each token.
func regDataVerdictVocabulary() []string {
	all := []RegistrationDataVerdict{
		RegistrationDataNoVerdict, RegistrationDataAccepted, RegistrationDataTooLarge,
		RegistrationDataTooManyMembers, RegistrationDataTooDeep,
		RegistrationDataUncanonicalizable,
	}
	out := make([]string, 0, len(all))
	for _, v := range all {
		out = append(out, v.String())
	}
	return out
}

// flatRefChain builds a document whose definitions form a chain of n links, each one
// referring to the next. Every definition is a sibling of the others, so the document
// nests only three containers deep however long the chain is — which is exactly why the
// depth cap cannot stand in for a bound on reference following.
func flatRefChain(n int) string {
	var b strings.Builder
	b.WriteString(`{"$defs":{`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"` + strconv.Itoa(i) + `":{"$ref":"#/$defs/` + strconv.Itoa(i+1) + `"}`)
	}
	b.WriteString(`,"` + strconv.Itoa(n) + `":{"type":"string"}},"$ref":"#/$defs/0"}`)
	return b.String()
}

// seededRefChain is a chain of `links` definitions the root enters at several points at
// once, seeds spaced `every` links apart and the deepest listed first. Every segment
// between two seeds is shorter than the cap while the chain as a whole is `links` hops,
// so it is refused only by a count that measures the document rather than the walk.
func seededRefChain(links, every int) string {
	var b strings.Builder
	b.WriteString(`{"allOf":[`)
	for i, seed := ((links-1)/every)*every, 0; i >= 0; i, seed = i-every, seed+1 {
		if seed > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"$ref":"#/$defs/` + strconv.Itoa(i) + `"}`)
	}
	b.WriteString(`],"$defs":{`)
	for i := 0; i < links; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"` + strconv.Itoa(i) + `":`)
		if i == links-1 {
			b.WriteString(`{"type":"string"}`)
			continue
		}
		b.WriteString(`{"$ref":"#/$defs/` + strconv.Itoa(i+1) + `"}`)
	}
	b.WriteString(`}}`)
	return b.String()
}

// sharedTailRefChain is a head chain of `head` definitions running into a tail chain of
// `tail`, with the root referencing both the head and the tail directly. The longest
// path is head+tail hops and the short branch straight to the tail is `tail`.
//
// Two things vary that must not change the answer, because neither is a property of the
// graph. shortBranchFirst swaps the order the root LISTS the two branches, which is what
// a walk following the document sees. headName and tailName set how the definitions
// SORT, which is what a walk draining a set of pending references sees — name the tail
// before the head and such a walk counts the tail first, so every later arrival finds it
// already known and measures nothing.
func sharedTailRefChain(head, tail int, shortBranchFirst bool, headName, tailName string) string {
	longBranch := `{"$ref":"#/$defs/` + headName + `0"}`
	shortBranch := `{"$ref":"#/$defs/` + tailName + `0"}`
	branches := longBranch + "," + shortBranch
	if shortBranchFirst {
		branches = shortBranch + "," + longBranch
	}
	var b strings.Builder
	b.WriteString(`{"allOf":[` + branches + `],"$defs":{`)
	for i := 0; i < head; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		next := headName + strconv.Itoa(i+1)
		if i == head-1 {
			next = tailName + "0"
		}
		b.WriteString(`"` + headName + strconv.Itoa(i) + `":{"$ref":"#/$defs/` + next + `"}`)
	}
	for i := 0; i < tail; i++ {
		b.WriteString(`,"` + tailName + strconv.Itoa(i) + `":`)
		if i == tail-1 {
			b.WriteString(`{"type":"string"}`)
			continue
		}
		b.WriteString(`{"$ref":"#/$defs/` + tailName + strconv.Itoa(i+1) + `"}`)
	}
	b.WriteString(`}}`)
	return b.String()
}

// pad2 keeps the generated member names the same width, so the lexicographic order
// the cut relies on is also the numeric one — "f9" would otherwise sort after "f63"
// and make the surviving set read as arbitrary.
func pad2(i int) string {
	s := strconv.Itoa(i)
	if len(s) < 2 {
		return "0" + s
	}
	return s
}

// oracleViolations runs the REAL faces and returns the two parallel lists. Paths
// come from the public Validate — the shape a caller actually sends — while the
// keywords come from the internal projection, because the wire carries prose the
// corpus deliberately does not pin.
func oracleViolations(s *RegistrationSchema, data map[string]any) (paths, keywords []string) {
	fes := s.Validate(data)
	vs := s.violations(anyOrEmpty(data))
	if len(fes) != len(vs) {
		panic("Validate and violations disagree about how many constraints failed")
	}
	paths = make([]string, 0, len(fes))
	keywords = make([]string, 0, len(vs))
	for i := range fes {
		if fes[i].GetPath() != vs[i].Path {
			panic("Validate and violations disagree about a pointer")
		}
		paths = append(paths, fes[i].GetPath())
		keywords = append(keywords, vs[i].Keyword)
	}
	return paths, keywords
}

func anyOrEmpty(data map[string]any) any {
	if data == nil {
		return map[string]any{}
	}
	return data
}

func assertStringsEqual(t *testing.T, caseName, what string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("validate vector %s: oracle %s=%v, intended %v", caseName, what, got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("validate vector %s: oracle %s=%v, intended %v", caseName, what, got, want)
		}
	}
}

// schemaVerdictVocabulary is every token the face can answer with. A port that grew a
// verdict the oracle does not have, or lost one it does, is caught by comparing this
// list rather than by whichever cases happen to exercise each token.
func schemaVerdictVocabulary() []string {
	all := []SchemaVerdict{
		SchemaNoVerdict, SchemaAccepted, SchemaMalformed, SchemaWrongDialect,
		SchemaRemoteRef, SchemaTooLarge, SchemaTooDeep, SchemaUnsafePattern,
		SchemaTooComplex, SchemaRefCycle, SchemaRefChainTooLong, SchemaCompileTimeout,
		SchemaUncompilable,
		SchemaNotPublished,
	}
	out := make([]string, 0, len(all))
	for _, v := range all {
		out = append(out, v.String())
	}
	return out
}
