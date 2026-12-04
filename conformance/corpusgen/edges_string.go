package main

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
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
const bareDomainPattern = `^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*` +
	`(:(6553[0-5]|655[0-2][0-9]|65[0-4][0-9]{2}|6[0-4][0-9]{3}|[1-5][0-9]{4}|[1-9][0-9]{0,3}))?$`

// bytesEdges emits the length boundary of a bytes field: exactly max_len bytes is a
// positive edge Go must accept, max_len+1 bytes trips bytes.max_len. The bytes are a
// run of one letter, deliberately not a parseable token, so the corpus proves the wire
// size rule alone and never a format rule.
func bytesEdges(fd protoreflect.FieldDescriptor, r *validate.BytesRules) []edge {
	n := r.GetMaxLen()
	if n == 0 {
		return nil
	}
	fit := bytes.Repeat([]byte{'a'}, ruleLength(n))
	over := bytes.Repeat([]byte{'a'}, ruleLength(n+1))
	return []edge{
		{label: "max_ok", valid: true, apply: setValue(fd, protoreflect.ValueOfBytes(fit))},
		{label: "too_long", want: "bytes.max_len", apply: setValue(fd, protoreflect.ValueOfBytes(over))},
	}
}

// maxRuleLength is the longest value the generator will build for a length rule.
const maxRuleLength = 1 << 24

// ruleLength is a length a rule states, as the int the builders take; a rule beyond what the
// generator can build stops the run.
func ruleLength(n uint64) int {
	if n > maxRuleLength {
		die("a length rule of %d is beyond what the generator builds", n)
		return 0
	}
	return int(n)
}

// stringEdges are the edges of a string field's pattern and length rules.
func stringEdges(fd protoreflect.FieldDescriptor, r *validate.StringRules) []edge {
	var es []edge
	if p := r.GetPattern(); p != "" {
		es = patternEdges(fd, p)
	}
	if n := r.GetMinLen(); n > 0 {
		short := strings.Repeat("a", ruleLength(n)-1)
		es = append(es, edge{
			label: "too_short", want: "string.min_len",
			apply: setValue(fd, protoreflect.ValueOfString(short)),
		})
	}
	if n := r.GetMaxLen(); n > 0 {
		long := strings.Repeat("a", ruleLength(n)+1)
		es = append(es, edge{
			label: "too_long", want: "string.max_len",
			apply: setValue(fd, protoreflect.ValueOfString(long)),
		})
	}
	return es
}

// patternEdges are the edges of a string pattern rule: a violating value per bad string and
// per killer the pattern rejects, and the boundary at the empty string.
func patternEdges(fd protoreflect.FieldDescriptor, p string) []edge {
	var es []edge
	// One INVALID mutant per badStrings entry the pattern rejects (option A), each
	// keyed by the stable badStrings index so IDs don't shift when the list grows.
	// This is where the money killers reach money fields.
	for _, i := range failingBadStringIdxs(p) {
		es = append(es, edge{
			label: fmt.Sprintf("pattern#%d", i), want: "string.pattern",
			apply: setValue(fd, protoreflect.ValueOfString(badStrings[i])),
		})
	}
	es = append(es, killerEdges(p, "killer", func(bad string) func(protoreflect.Message) {
		return setValue(fd, protoreflect.ValueOfString(bad))
	})...)
	// The empty-string boundary: if the pattern ACCEPTS "" it is a positive case
	// (money — the empty-money blind spot; proves clients accept ""); if it REJECTS "" then
	// the zero value is invalid, so omission must be rejected (pattern-derived
	// required-presence, e.g. Quota.metric) — only meaningful for a non-optional
	// field whose cleared value really is "".
	if regexp.MustCompile(p).MatchString("") {
		es = append(es, edge{label: "empty_ok", valid: true, apply: setValue(fd, protoreflect.ValueOfString(""))})
	} else if !fd.HasPresence() {
		es = append(es, edge{label: "missing_empty", want: "string.pattern", apply: clearField(fd)})
	}
	return es
}

// killerEdges are the pattern-specific killers of p, so a family's own refusal shapes reach
// the corpus — and therefore the Pydantic and Zod replays — without widening the shared
// table. Each is asserted to actually fail its pattern, so a stale entry cannot sit here
// as a silent no-op. label names the edge family; act is the action that sets one killer.
func killerEdges(p, label string, act func(bad string) func(protoreflect.Message)) []edge {
	re := regexp.MustCompile(p)
	es := make([]edge, 0, len(patternKillers[p]))
	for i, bad := range patternKillers[p] {
		if re.MatchString(bad) {
			die("patternKillers[%q][%d] = %q is ACCEPTED by the pattern — it would emit a case asserting the opposite",
				p, i, bad)
		}
		es = append(es, edge{label: fmt.Sprintf("%s#%d", label, i), want: "string.pattern", apply: act(bad)})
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

// badString returns the FIRST badStrings entry the pattern rejects — the single-emit
// form used for list items (multi-emit belongs to scalar stringEdges only, so list
// edges don't amplify). Shares failingBadStringIdxs so both sites agree on "bad".
func badString(pattern string) (string, bool) {
	if idxs := failingBadStringIdxs(pattern); len(idxs) > 0 {
		return badStrings[idxs[0]], true
	}
	return "", false
}
