package helpers

import (
	"regexp"
	"slices"
	"sort"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

type patternCase struct {
	name    string
	pattern string
	want    bool
}

// buildRegSchemaPatternVectors enumerates the pattern alphabet on its own. Both
// directions of the cross-engine gap are represented: constructs RE2 refuses and
// the other two take, and constructs RE2 (or Python) takes and JavaScript does not
// — the second kind being the dangerous one, because nothing errors and the two
// engines simply match different strings.
func buildRegSchemaPatternVectors(t *testing.T) []patternVector {
	t.Helper()
	cases := slices.Concat(
		sharedAlphabetPatternCases(),
		foreignConstructPatternCases(),
		allowlistPatternCases(),
		nestedQuantifierPatternCases(),
		repeatAndBracketPatternCases(),
	)

	out := make([]patternVector, 0, len(cases))
	for _, c := range cases {
		got := IsSafeSchemaPattern(c.pattern)
		if got != c.want {
			t.Fatalf("pattern vector %s: oracle safe=%v, intended=%v for %q", c.name, got, c.want, c.pattern)
		}
		// Self-consistency: a pattern this rule ADMITS must be one Go can actually
		// compile, or the alphabet promises an agreement the Go SDK cannot keep.
		if got {
			if _, err := regexp.Compile(c.pattern); err != nil {
				t.Fatalf(
					"pattern vector %s: the alphabet admits %q, which Go refuses to compile: %v",
					c.name,
					c.pattern,
					err,
				)
			}
		}
		out = append(out, patternVector{Name: c.name, Pattern: c.pattern, Safe: got, Outcome: vectorio.Accepted})
	}
	return out
}

// sharedAlphabetPatternCases are the alphabet all three engines share, and its edges.
func sharedAlphabetPatternCases() []patternCase {
	return []patternCase{
		// Accepted — the alphabet all three engines share.
		{"empty", "", true},
		{"literal", "abc", true},
		{"anchored_class", "^[A-Z]{2}[0-9]+$", true},
		{"alternation", "^(cat|dog)$", true},
		{"capturing_group", "^(ab)+$", true},
		{"non_capturing_group", "^(?:ab)+$", true},
		// Refused by the nested-quantifier rule, not by the alphabet: the body of the
		// quantified group can itself vary in length, which is the shape a backtracking
		// engine explores exponentially. A safe rewrite exists ("^(?:abc|a)+$" is not
		// one — it branches; "^a(?:bc)?$" without the outer repeat is).
		{"quantified_group_with_optional_body", "^(?:a(?:bc)?)+$", false},
		{"shared_escape_classes", `^\d+\w+$`, true},
		// \s is NOT shared: three engines, three whitespace sets, and the difference is
		// silent — every one of them compiles the pattern.
		{"whitespace_class", `^a\sb$`, false},
		{"negated_whitespace_class", `^a\Sb$`, false},
		// An explicit class says what was meant, and means it everywhere.
		{"explicit_space_class", `^a[ \t]b$`, true},
		{"escaped_metacharacters", `^\.\+\*\?\[\]\{\}$`, true},
		// An escaped paren followed by "?=" is a LITERAL "(?=", not a lookahead. The
		// scan has to consume the escape or it refuses a pattern every engine accepts.
		{"escaped_paren_before_a_question_mark", `^\(\?=x\)$`, true},
		// The inverse trap: a backslash that is itself escaped leaves the next
		// character as syntax. Without this case an implementation that skipped one
		// character per backslash unconditionally would agree everywhere else.
		{"escaped_backslash_then_a_group", `^\\(?:ab)$`, true},
		// "[]" straight after the opening bracket is a literal in POSIX and an empty
		// class in ECMA, and the engines disagree about whether the whole thing even
		// compiles — so the shape is refused rather than left to them.
		{"class_opening_with_a_bracket", `^[][]$`, false},
	}
}

// foreignConstructPatternCases are constructs some engines refuse or read differently.
func foreignConstructPatternCases() []patternCase {
	return []patternCase{
		// Refused — legal ECMA-262, no RE2 equivalent.
		{"lookahead", "^(?=.*x).+$", false},
		{"negative_lookahead", "^(?!x).*$", false},
		{"lookbehind", "(?<=a)b", false},
		{"negative_lookbehind", "(?<!a)b", false},
		{"ecma_named_group", "(?<year>[0-9]{4})", false},
		{"atomic_group", "(?>a+)b", false},
		{"backreference", `^(a)\1$`, false},
		// The \k escape alone. The named group it would refer to is left out, because
		// "(?<x>" breaks the group-opening rule by itself (ecma_named_group covers it).
		{"named_backreference", `^a\k<x>$`, false},

		// Refused — taken by RE2 or Python and NOT by JavaScript, or taken by both
		// with different meanings. These are the silent ones.
		{"inline_flags", "(?i)abc", false},
		{"go_named_group", "(?P<year>[0-9]{4})", false},
		// The one-letter spelling, so the \p and \P escapes are the one fault. The
		// braced "\p{L}" also breaks the brace rule: every scanner reads "{L}" on its
		// own, and "{L}" is not a counted repeat.
		{"unicode_property_class", `^\pL+$`, false},
		{"negated_unicode_property_class", `^\PL+$`, false},
		{"text_start_anchor", `\Aabc`, false},
		{"text_end_anchor", `abc\z`, false},
		{"absolute_end_anchor", `abc\Z`, false},
		{"literal_span", `\Qa.b\E`, false},
		// The one fault is "[:" inside the bracket expression. The class closes at
		// ":]", so no second "]" is left over to break the unmatched-"]" rule as well.
		{"posix_class", "^[[:alpha:]+$", false},
	}
}

// allowlistPatternCases are escapes the allowlist refuses, and the \x shape it admits.
func allowlistPatternCases() []patternCase {
	return []patternCase{
		// Refused by the ALLOWLIST rather than by a named exclusion. Each of these was
		// admitted while the rule enumerated the divergent escapes instead of the
		// portable ones, and each was found by trying rather than by reasoning — which
		// is the argument for stating the rule from this side.
		//
		// \B is the one that matters most: all three engines compile it and then
		// disagree about the empty string, where RE2 and ECMA-262 find no word boundary
		// and Python does. Nothing errors, so only a match test could ever have caught
		// it. \b agrees on its own and is refused with it, because it is near-useless
		// in an anchored field matcher and [\b] is a different construct that RE2
		// rejects outright.
		{"word_boundary", `\bword\b`, false},
		{"non_word_boundary", `a\Bb`, false},
		{"backspace_in_class", `[\b]`, false},
		// A control escape, a JavaScript-only unicode escape, and an alert: each
		// compiles somewhere and fails somewhere else.
		{"control_escape", `\cA`, false},
		{"js_unicode_escape", "\\u0041", false},
		{"alert_escape", `\a`, false},
		// An identity escape — a backslash before a character that is not a regex
		// metacharacter. RE2 and Python allow it; ECMA-262 under the `u` flag refuses
		// it, and the TypeScript validator compiles every pattern with that flag. The
		// character itself is always admitted, so the rewrite is to delete a backslash.
		{"identity_escape_hyphen", `a\-z`, false},
		{"identity_escape_underscore", `\_`, false},
		{"class_range_from_a_class", `[\w-x]`, false},
		// \xHH is admitted by SHAPE — exactly two hex digits. The brace form is an RE2
		// spelling the other two refuse, and a short one is refused by all three.
		{"hex_escape", `^\x41$`, true},
		{"hex_escape_lowercase_in_class", `^[\x0a]$`, true},
		{"brace_hex_escape", `\x{41}`, false},
		{"short_hex_escape", `\x4`, false},
		{"non_hex_escape", `\xZZ`, false},
		// \0 agrees on its own and is still refused: admitting it would consume the
		// "\0" of "\012" and leave "12" as literals, silently admitting an octal escape
		// the engines do NOT agree on.
		{"null_escape", `\0`, false},
		{"octal_escape", `\012`, false},
	}
}

// nestedQuantifierPatternCases are the catastrophic-backtracking shapes.
func nestedQuantifierPatternCases() []patternCase {
	return []patternCase{
		// Refused — nested quantifiers. Catastrophic backtracking needs neither
		// lookaround nor backreferences, so the escape list above does not cover it,
		// and no timer in the backtracking ports could: a regex spin holds CPython's
		// interpreter and blocks Node's event loop.
		{"quantified_group_with_inner_plus", `(a+)+$`, false},
		{"quantified_group_with_inner_star", `^(?:a*)*b$`, false},
		{"quantified_group_with_inner_optional", `(a?)+$`, false},
		{"quantified_group_with_alternation", `(a|a)*$`, false},
		{"quantified_group_with_class_repeat", `([a-zA-Z]+)*$`, false},
		// The same group WITHOUT the outer quantifier is ordinary and admitted.
		{"unquantified_group_with_alternation", `^(cat|dog)$`, true},
		{"quantified_group_with_a_fixed_body", `^(?:ab)+$`, true},
	}
}

// repeatAndBracketPatternCases are repeat bounds, braces, bracket expressions and
// patterns no engine compiles.
func repeatAndBracketPatternCases() []patternCase {
	return []patternCase{
		// Refused — a repeat bound the engines do not share. RE2 refuses a count over
		// 1000 outright where the other two expand it.
		{"repeat_at_the_portable_bound", `^a{1000}$`, true},
		// A counted repeat with no first bound. RE2 reads "a{,5}" as the five literal
		// characters and Python reads it as a repeat of zero to five, so both engines
		// compile the pattern and then disagree about which payloads match it — the
		// silent class, and the reason the first bound is now required. "{n,}" is a
		// different shape and stays admitted.
		{"repeat_missing_the_first_bound", `^a{,5}$`, false},
		{"open_ended_repeat_keeps_its_empty_second_part", `^a{2,}$`, true},
		// A body with more than two parts. Every engine refuses it, but this port's
		// scanner admitted it: JavaScript's String.split takes an element LIMIT that
		// discards the remainder, where Go's SplitN and Python's maxsplit keep it, so
		// "1,2,3" arrived as two clean numbers here and as "1" and "2,3" there.
		{"repeat_with_three_parts", `^a{1,2,3}$`, false},
		// A closing brace that closes nothing. RE2 and Python read it as a literal and
		// ECMA-262 under the `u` flag refuses it, exactly like the unmatched "]" above.
		{"unmatched_closing_brace", `^price}$`, false},
		{"escaped_closing_brace_is_a_literal", `^price\}$`, true},
		{"repeat_over_the_portable_bound", `^a{1001}$`, false},
		{"open_ended_repeat", `^a{2,}$`, true},
		{"bare_brace", `a{`, false},

		// Refused — bracket expressions the engines read differently.
		// As posix_class, with the "[:" after the first member of the class.
		{"posix_class_mid_bracket", "^[a[:alpha:]+$", false},
		{"unmatched_closing_bracket", `]`, false},
		{"unclosed_class", `^[abc`, false},

		// Refused — not a pattern any engine compiles.
		{"trailing_backslash", `abc\`, false},
		{"bare_group_prefix", "(?", false},
	}
}

// portablePatternEscapes renders the admitted escape set as sorted characters, so the
// corpus carries the rule itself rather than a description of it. Both halves are
// emitted together — the classes and control characters, and the metacharacters that
// stand for themselves — because the contract states one alphabet, not two.
//
// `x` is deliberately absent: \xHH is admitted by shape, not by letter, so a single
// character could not represent it and a port that dropped the two-hex-digit rule
// would still match this string.
func portablePatternEscapes() string {
	out := make([]byte, 0, len(portableEscapes)+len(portableSyntaxEscapes))
	for c := range portableEscapes {
		out = append(out, c)
	}
	for c := range portableSyntaxEscapes {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return string(out)
}
