package helpers

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

// --- schema scan --------------------------------------------------------------

// nonSchemaKeywords hold arbitrary JSON DATA, not subschemas. Their contents are
// never inspected for keywords, so a `const` that happens to carry a "$ref" member
// is a value a payload may equal rather than a reference to resolve. Their nesting
// is still bounded — the lexical depth scan runs over the raw bytes and does not
// care which keyword a container sits under.
var nonSchemaKeywords = map[string]bool{
	"const": true, "default": true, "enum": true, "examples": true,
}

// schemaMapKeywords map NAMES to subschemas. Their child keys are property or
// definition names rather than keywords, so the child object is descended one level
// as a plain container: `{"properties": {"$ref": {...}}}` declares a property called
// "$ref", not a reference.
var schemaMapKeywords = map[string]bool{
	"properties": true, "patternProperties": true, "$defs": true,
	"definitions": true, "dependentSchemas": true,
}

// rawNestingDepth returns the deepest JSON container nesting in raw, counted
// lexically — no parse, no recursion, one pass over the bytes.
//
// It is string-aware, so a brace inside a string literal is text rather than a
// container, and escape-aware so a literal quote does not end the string early. It
// does NOT check that the brackets balance: an unbalanced document is the parser's
// to reject, and this only has to produce an upper bound on how deep a parser would
// have to descend.
//
// Byte-wise rather than rune-wise on purpose. Every delimiter it looks for is
// ASCII, and no continuation byte of a multi-byte UTF-8 sequence can collide with
// one, so decoding first would cost a pass and change nothing.
func rawNestingDepth(raw []byte) int {
	depth, deepest := 0, 0
	inString, escaped := false, false
	for _, b := range raw {
		if inString {
			switch {
			case escaped:
				escaped = false
			case b == '\\':
				escaped = true
			case b == '"':
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > deepest {
				deepest = depth
			}
		case '}', ']':
			depth--
		}
	}
	return deepest
}

// scanRegistrationSchema walks the decoded document once, enforcing the dialect,
// reference and pattern rules. Depth is NOT its business — rawNestingDepth owns
// that bound and has already run, which is what lets this walk recurse freely.
//
// The first failure decides, and the order of the checks within a level is fixed
// (dialect, then references, then patterns) so a document breaking two rules always
// gets the same answer.
func scanRegistrationSchema(node any) SchemaVerdict {
	switch n := node.(type) {
	case map[string]any:
		return scanSchemaObject(n)
	case []any:
		for _, item := range n {
			if v := scanRegistrationSchema(item); v != SchemaAccepted {
				return v
			}
		}
	}
	return SchemaAccepted
}

// scanSchemaObject checks one schema object's own keywords, then each member's value.
func scanSchemaObject(n map[string]any) SchemaVerdict {
	if v := checkSchemaKeywords(n); v != SchemaAccepted {
		return v
	}
	// Sorted so a document with two faults answers the same way on every run;
	// Go's map order is randomised and the verdict must not be.
	for _, k := range slices.Sorted(maps.Keys(n)) {
		// A non-schema keyword's value is DATA. Its contents are not read as
		// keywords at all, so a `const` carrying a "$ref" member is a value a
		// payload may equal rather than a reference to resolve.
		if nonSchemaKeywords[k] {
			continue
		}
		if v := scanSchemaMember(k, n[k]); v != SchemaAccepted {
			return v
		}
	}
	return SchemaAccepted
}

// scanSchemaMember scans the value of the member named k.
func scanSchemaMember(k string, child any) SchemaVerdict {
	if sub, ok := child.(map[string]any); ok && schemaMapKeywords[k] {
		// The child's KEYS are property or definition names, never keywords, so only
		// its values are read as schemas.
		for _, name := range slices.Sorted(maps.Keys(sub)) {
			if v := scanRegistrationSchema(sub[name]); v != SchemaAccepted {
				return v
			}
		}
		return SchemaAccepted
	}
	// Not the shape a schema-map keyword takes: walk it generically rather than
	// guess. An invalid schema is the compiler's to reject.
	return scanRegistrationSchema(child)
}

// --- work bound ----------------------------------------------------------------

// branchKeywords hold a LIST of subschemas, each of which may be evaluated against
// the same instance. They are what makes cost multiply along a reference chain:
// nesting an `anyOf` pair ten deep is 2^10 evaluations in a document a reader would
// call small.
var branchKeywords = map[string]bool{
	"anyOf": true, "oneOf": true, "allOf": true, "prefixItems": true,
}

// singleSubschemaKeywords hold exactly one subschema.
var singleSubschemaKeywords = map[string]bool{
	"not": true, "if": true, "then": true, "else": true,
	"items": true, "contains": true, "propertyNames": true,
	"additionalProperties": true, "unevaluatedProperties": true,
	"unevaluatedItems": true, "contentSchema": true,
}

// costCeiling is the saturation point. Counting stops here rather than continuing to
// a number that would overflow: past the cap the exact value carries no information,
// and a chain twenty levels longer than the cap would wrap an int to something small
// and pass.
const costCeiling = MaxRegistrationSchemaEvaluations + 1

// checkEvaluationCost bounds how much work validating a payload can cost, and — as a
// consequence of having to follow every reference to count — decides two more
// questions the compiler would otherwise answer inconsistently across the three
// languages: whether a reference cycle is present, and whether a same-document
// reference resolves at all.
func checkEvaluationCost(doc any) SchemaVerdict {
	w := &costWalker{
		root:    doc,
		anchors: map[string]any{},
		memo:    map[string]refFacts{},
		onStack: map[string]bool{},
		verdict: SchemaAccepted,
	}
	collectAnchors(doc, w.anchors)
	cost, _ := w.cost(doc, 0)
	if w.verdict != SchemaAccepted {
		return w.verdict
	}
	if cost > MaxRegistrationSchemaEvaluations {
		return SchemaTooComplex
	}
	return SchemaAccepted
}

type costWalker struct {
	root    any
	anchors map[string]any
	// memo maps a resolved reference location to what is true of it, so a target reached
	// twice is counted once.
	memo    map[string]refFacts
	onStack map[string]bool // resolved locations currently being counted, which is how a cycle is seen
	verdict SchemaVerdict
}

// refFacts is what a resolved reference location is worth, remembered once.
//
// Both fields are properties of the LOCATION rather than of the walk that reached it.
// That is what makes them safe to memoise, and it is what the chain bound needs: cost
// is the same by whichever route a target is reached, and chain length is not, so a
// memo holding cost alone answers a later, longer route with a number that says
// nothing about how much chain remains beneath it.
type refFacts struct {
	cost  int // worst-case subschema evaluations at the target
	below int // longest chain of further $ref hops starting at the target
}

// fail records the first failure and returns a saturated cost so the walk unwinds
// without doing more work.
func (w *costWalker) fail(v SchemaVerdict) int {
	if w.verdict == SchemaAccepted {
		w.verdict = v
	}
	return costCeiling
}

func addCost(a, b int) int {
	if a >= costCeiling || b >= costCeiling || a+b >= costCeiling {
		return costCeiling
	}
	return a + b
}

// cost is the worst-case number of subschema evaluations `node` can require against
// one instance. A boolean schema is one. An object schema is itself plus everything
// it can delegate to.
//
// It returns a second number in the same pass: the longest chain of $ref hops that
// starts anywhere inside `node`. The reference bound is over the longest PATH, so
// something has to compute it, and this walk already follows every reference to its
// target — counting the two together is what keeps them consistent.
//
// $defs and definitions are deliberately NOT counted: they are reachable only
// through a reference, and counting them here as well as at the reference would
// charge a shared definition once per declaration plus once per use.
func (w *costWalker) cost(node any, hops int) (int, int) {
	if w.verdict != SchemaAccepted {
		return costCeiling, 0
	}
	obj, ok := node.(map[string]any)
	if !ok {
		// A boolean schema, or a value in a position this walk does not model.
		return 1, 0
	}
	total, below := 1, 0
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		// Data, or a declaration that costs nothing until it is referenced.
		if nonSchemaKeywords[k] || k == "$defs" || k == "definitions" {
			continue
		}
		c, b := w.keywordCost(k, obj[k], hops)
		total, below = addCost(total, c), max(below, b)
		if total >= costCeiling {
			return costCeiling, below
		}
	}
	return total, below
}

// keywordCost is what the keyword k, holding v, adds to its schema object: the
// summed cost of what it delegates to, and the longest $ref chain below it.
func (w *costWalker) keywordCost(k string, v any, hops int) (int, int) {
	if isReferenceKeyword(k) {
		ref, isString := v.(string)
		if !isString {
			return 0, 0
		}
		c, b := w.refCost(ref, hops+1)
		// The reference is itself a hop, so the chain through it is one longer
		// than whatever chain remains below its target.
		return c, 1 + b
	}
	total, below := 0, 0
	for _, sub := range subschemasOf(k, v) {
		c, b := w.cost(sub, hops)
		total, below = addCost(total, c), max(below, b)
	}
	return total, below
}

// subschemasOf lists the subschemas the keyword k applies, and none for a keyword
// that applies none. A value without the keyword's shape is read as one subschema.
func subschemasOf(k string, v any) []any {
	switch {
	case branchKeywords[k]:
		if items, isList := v.([]any); isList {
			return items
		}
	case schemaMapKeywords[k]:
		if sub, isMap := v.(map[string]any); isMap {
			values := make([]any, 0, len(sub))
			for _, name := range slices.Sorted(maps.Keys(sub)) {
				values = append(values, sub[name])
			}
			return values
		}
	case !singleSubschemaKeywords[k]:
		return nil
	}
	return []any{v}
}

// refCost counts a reference's target once and remembers it, and enforces the chain
// bound at this reference. A location already being counted is a cycle: its cost is
// not finite, and every port aborts on it rather than answering.
//
// hops is the number of references already followed to reach this one, tracked
// explicitly rather than read off the size of onStack. The two agree here, where the
// walk recurses and onStack mirrors the path, and they do NOT agree in a port whose walk
// is iterative and whose equivalent set is a search frontier rather than a path. The
// bound is a number in the contract, so the three SDKs have to compute the same quantity
// by construction and not by coincidence.
//
// The chain through this reference is hops + below: what it took to arrive, plus what
// remains beneath the target. Both halves are needed. A count that watches only the
// first half measures the walk instead of the document — it passes a chain split into
// short segments that are each entered from the root, and it answers the same graph
// differently depending on the order the document happens to list its references in.
func (w *costWalker) refCost(ref string, hops int) (int, int) {
	cost, below, judge := w.refFacts(ref, hops)
	if !judge {
		return cost, below
	}
	// ONE check, at the reference site, so it is applied identically whether the target
	// was just walked or was already known. Splitting it — once where a target is
	// counted and again where the memo answers — states the same condition twice, and a
	// condition stated twice is a condition neither statement is responsible for.
	if hops+below > MaxRegistrationSchemaRefHops {
		return w.fail(SchemaRefChainTooLong), below
	}
	return cost, below
}

// refFacts produces a reference target's facts, from the memo when the target has been
// counted before and by walking it otherwise.
//
// judge is false when the walk has already reached a verdict of its own — a cycle, an
// unresolvable reference, a chain past the recursion guard — and the caller should
// propagate that rather than measure a chain that no longer means anything.
func (w *costWalker) refFacts(ref string, hops int) (cost, below int, judge bool) {
	if f, seen := w.memo[ref]; seen {
		return f.cost, f.below, true
	}
	if w.onStack[ref] {
		return w.fail(SchemaRefCycle), 0, false
	}
	// After the cycle check, so a chain that closes on itself still reports the more
	// specific diagnosis. This is NOT the bound — the bound is the hops+below check,
	// which is exact. It is a recursion guard: cost and refCost call each other, so
	// without it a chain as long as the size cap admits would be walked as deep as it
	// is long before anything refused it.
	if hops > MaxRegistrationSchemaRefHops {
		return w.fail(SchemaRefChainTooLong), 0, false
	}
	target, ok := w.resolve(ref)
	if !ok {
		return w.fail(SchemaUncompilable), 0, false
	}
	w.onStack[ref] = true
	c, b := w.cost(target, hops)
	delete(w.onStack, ref)
	// A walk cut short by the cost ceiling memoises a partial `below`, which cannot
	// produce a wrong accept: a saturated cost is MaxRegistrationSchemaEvaluations+1,
	// so the document is refused as too complex whatever its chain length.
	w.memo[ref] = refFacts{cost: c, below: b}
	return c, b, true
}

// resolve follows a same-document reference. The scan has already refused anything
// that does not begin with "#", so only three forms reach here: the whole document,
// an RFC 6901 pointer into it, and a $anchor name.
func (w *costWalker) resolve(ref string) (any, bool) {
	frag := strings.TrimPrefix(ref, "#")
	if frag == "" {
		return w.root, true
	}
	if !strings.HasPrefix(frag, "/") {
		target, ok := w.anchors[frag]
		return target, ok
	}
	node := w.root
	for _, tok := range strings.Split(strings.TrimPrefix(frag, "/"), "/") {
		next, ok := pointerStep(node, strings.NewReplacer("~1", "/", "~0", "~").Replace(tok))
		if !ok {
			return nil, false
		}
		node = next
	}
	return node, true
}

// pointerStep follows one unescaped RFC 6901 token from node.
func pointerStep(node any, tok string) (any, bool) {
	switch n := node.(type) {
	case map[string]any:
		next, ok := n[tok]
		return next, ok
	case []any:
		i, err := strconv.Atoi(tok)
		if err != nil || i < 0 || i >= len(n) {
			return nil, false
		}
		return n[i], true
	}
	return nil, false
}

// collectAnchors indexes every $anchor in the document so a "#name" reference can be
// resolved without a second walk per reference.
func collectAnchors(node any, out map[string]any) {
	switch n := node.(type) {
	case map[string]any:
		if a, ok := n["$anchor"].(string); ok {
			if _, dup := out[a]; !dup {
				out[a] = n
			}
		}
		for _, k := range slices.Sorted(maps.Keys(n)) {
			collectAnchors(n[k], out)
		}
	case []any:
		for _, item := range n {
			collectAnchors(item, out)
		}
	}
}

func isReferenceKeyword(k string) bool {
	for _, kw := range referenceKeywords {
		if k == kw {
			return true
		}
	}
	return false
}

// referenceKeywords name the members whose value is a reference. $recursiveRef is
// the 2019-09 spelling; it is listed so a document mixing drafts cannot smuggle a
// remote target through a keyword this draft ignores.
var referenceKeywords = []string{"$ref", "$dynamicRef", "$recursiveRef"}

// checkSchemaKeywords applies the per-object rules: the dialect a $schema names,
// whether a reference stays inside the document, and whether a pattern is one all
// three languages express the same way.
func checkSchemaKeywords(obj map[string]any) SchemaVerdict {
	if s, ok := obj["$schema"].(string); ok && !isRegistrationSchemaDialect(s) {
		return SchemaWrongDialect
	}
	if hasRemoteReference(obj) {
		return SchemaRemoteRef
	}
	return checkSchemaPatterns(obj)
}

// hasRemoteReference reports whether a reference keyword of obj names something outside the
// document. A same-document reference starts at the document root ("#/$defs/x") or at an
// anchor in it ("#name"). Anything else — an absolute URL, a relative file name, a bare
// fragmentless URI — names a resource this document does not carry, and resolving it is the
// fetch the contract forbids.
func hasRemoteReference(obj map[string]any) bool {
	for _, kw := range referenceKeywords {
		if ref, ok := obj[kw].(string); ok && !strings.HasPrefix(ref, "#") {
			return true
		}
	}
	return false
}

// checkSchemaPatterns refuses a pattern that is not one all three languages express the same
// way, in pattern and in patternProperties.
func checkSchemaPatterns(obj map[string]any) SchemaVerdict {
	if p, ok := obj["pattern"].(string); ok && !IsSafeSchemaPattern(p) {
		return SchemaUnsafePattern
	}
	// patternProperties states its regexes as KEYS, so they are checked here rather
	// than by the generic pattern branch above.
	if pp, ok := obj["patternProperties"].(map[string]any); ok {
		for _, p := range slices.Sorted(maps.Keys(pp)) {
			if !IsSafeSchemaPattern(p) {
				return SchemaUnsafePattern
			}
		}
	}
	return SchemaAccepted
}
