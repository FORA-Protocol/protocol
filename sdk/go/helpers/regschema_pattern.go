package helpers

import (
	"sort"
	"strconv"
	"strings"
)

// portableEscapes are the escape letters every engine spells the same way AND reads
// the same way. It is an ALLOWLIST, and that is the whole point: the set of escapes
// the three engines disagree about is open-ended, so enumerating it means adding an
// entry every time somebody finds another one. Two successive reviews found new
// counterexamples by trying, which is the signature of a rule stated from the wrong
// side. The portable set, by contrast, is small, closed and checkable.
//
//	d, D, w, W  the digit and word classes, once Python is pinned to ASCII. These
//	            are the two the whole feature would be useless without.
//	n, r, t, f, v  the control characters, identical everywhere.
//
// `x` is admitted separately, and only as \xHH with exactly two hex digits — see
// hexEscapeLen. Nothing else is: \0 is excluded even though it agrees on its own,
// because admitting it would consume the "\0" of "\012" and leave "12" as literals,
// silently admitting an octal escape the engines do NOT agree on.
//
// What the exclusions cost, and why each is right:
//
//	s, S     the whitespace class: three engines, three different sets. RE2 is
//	         [\t\n\f\r ], Python adds the vertical tab, and ECMA-262 adds both that
//	         and every Unicode space separator — so `^a\sb$` accepts a non-breaking
//	         space in one SDK and refuses it in the other two.
//	b, B     \B disagrees on the empty string: a word boundary is absent there for
//	         RE2 and ECMA-262 and present for Python, so \B matches in two engines
//	         and not the third with nothing logged. \b agrees on its own, but it is
//	         near-useless in a fully anchored field matcher and it cannot be
//	         admitted without also reasoning about [\b], which RE2 rejects outright.
//	1-9, k   backreferences: RE2 has neither, and both are the classic
//	         catastrophic-backtracking construct in the engines that do.
//	p, P     Unicode property classes: RE2 has them and ECMA-262 has them only
//	         under the `u` flag, which is not a portable assumption to build a
//	         published rule on.
//	A, z, Z  text anchors: RE2 spells them, ECMA-262 has only ^ and $.
//	-, _, :, ;, and the rest of the punctuation: escaping a character that is not
//	         a regex metacharacter is an "identity escape". RE2 and Python allow
//	         it; ECMA-262 under the `u` flag REFUSES it, and the TypeScript port's
//	         validator compiles every pattern with that flag. Write the character
//	         itself instead.
//
// The set was derived by measurement, not by reasoning: every ASCII escape was run
// through all three engines in bare, in-class and anchored position, and only those
// that compiled AND matched identically in all three, in every position, are here.
var portableEscapes = map[byte]bool{
	'd': true, 'D': true, 'w': true, 'W': true,
	'n': true, 'r': true, 't': true, 'f': true, 'v': true,
}

// portableSyntaxEscapes are the regex metacharacters an author escapes to mean the
// character itself. Unlike the identity escapes above, every engine accepts these —
// they are the characters that NEED escaping, so no dialect can refuse them.
var portableSyntaxEscapes = map[byte]bool{
	'$': true, '(': true, ')': true, '*': true, '+': true, '.': true,
	'/': true, '?': true, '[': true, '\\': true, ']': true, '^': true,
	'{': true, '|': true, '}': true,
}

// hexEscapeLen reports the length of a \xHH escape at the start of s, or 0 if s does
// not begin with one. Exactly two hex digits: \x41 is read the same by all three
// engines, while the brace form \x{41} is an RE2 spelling that the other two refuse,
// and a short \x4 is refused by all three.
func hexEscapeLen(s string) int {
	if len(s) < 4 || s[0] != '\\' || s[1] != 'x' {
		return 0
	}
	if !isHexDigit(s[2]) || !isHexDigit(s[3]) {
		return 0
	}
	return 4
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// shorthandClassEscapes are the escapes that stand for a SET of characters rather
// than for one. A set cannot be the endpoint of a range, and the engines disagree
// about whether saying so is an error or a reinterpretation.
var shorthandClassEscapes = map[byte]bool{'d': true, 'D': true, 'w': true, 'W': true}

// isRangeHyphenAt reports whether the byte at i is a "-" acting as a range operator
// inside a bracket expression, rather than the literal hyphen a class is allowed to
// end with ("[a-z-]") or begin with ("[-a-z]").
func isRangeHyphenAt(p string, i int) bool {
	return i < len(p) && p[i] == '-' && i+1 < len(p) && p[i+1] != ']'
}

// IsSafeSchemaPattern reports whether a `pattern` uses only constructs all three
// SDK languages express identically.
//
// Draft 2020-12 patterns are ECMA-262, and the three SDKs run three different
// engines over them: Go's RE2, JavaScript's RegExp, and Python's re. The three
// intersect on far less than any one of them accepts, and BOTH directions of the
// gap are a bug this face exists to close. Lookaround, atomic groups and
// backreferences are legal ECMA and refused by RE2, so a schema using them compiles
// in two SDKs and fails in the third. Inline flags, Unicode property classes, text
// anchors and POSIX bracket names run the other way — RE2 (or Python) takes them
// and JavaScript does not, or takes them to mean something else. The second kind is
// the more dangerous, because nothing errors: two SDKs both compile the pattern and
// then disagree about which payloads match it.
//
// So the admitted alphabet is the intersection, expressed as six rules:
//
//  1. an escape names a portable class, control character, \xHH, or a metacharacter
//     standing for itself — see portableEscapes, an ALLOWLIST;
//  2. a group opens with `(` or `(?:` and nothing else;
//  3. `[:` does not appear inside a bracket expression, at any position — it is a
//     POSIX class name to RE2 and the literal characters to JavaScript;
//  4. a bracket expression closes, and does not open with `]`;
//  5. a counted repeat does not exceed maxPortableRepeat;
//  6. no quantified group has a body that can itself repeat or branch.
//
// Rule 6 is aimed at catastrophic backtracking SEPARATELY and deliberately, because
// nothing in rules 1-5 covers it: `(a+)+` needs neither lookaround nor a
// backreference and sits comfortably inside the alphabet. See hasNestedQuantifier.
//
// The scan is syntactic and deliberately a little conservative. It tracks escaping,
// so a literal `\(` is not read as a group, and it tracks bracket-expression
// interiors, because the constructs above mean different things inside a class than
// outside one. Over-refusing costs an author a rewrite; under-refusing costs the SDKs
// the agreement they exist to provide.
func IsSafeSchemaPattern(p string) bool {
	s := patternScan{p: p}
	for ; s.i < len(p); s.i++ {
		if !s.step() {
			return false
		}
	}
	// An unclosed class is a literal '[' to RE2 and a syntax error to ajv.
	return !s.inClass && !hasNestedQuantifier(p)
}

// patternScan is the position of IsSafeSchemaPattern's pass over one pattern. Each
// method judges the construct that starts at i, leaves i on the construct's last
// byte, and reports whether every engine reads it the same way.
type patternScan struct {
	p       string
	i       int
	inClass bool // inside a [...] bracket expression
}

func (s *patternScan) step() bool {
	switch {
	case s.p[s.i] == '\\':
		return s.escape()
	case s.inClass:
		return s.insideClass()
	default:
		return s.outsideClass()
	}
}

// escape judges the backslash sequence at i, inside a class or outside one.
func (s *patternScan) escape() bool {
	if s.i+1 >= len(s.p) {
		// A trailing backslash is not a pattern any engine compiles.
		return false
	}
	if n := hexEscapeLen(s.p[s.i:]); n > 0 {
		s.i += n - 1 // the whole \xHH is consumed, never re-read as syntax
		return true
	}
	c := s.p[s.i+1]
	if !portableEscapes[c] && !portableSyntaxEscapes[c] {
		return false
	}
	// A range whose endpoint is a shorthand CLASS rather than a character —
	// "[\w-x]". RE2 reads it as a range and compiles; Python and ECMA-262 under
	// the `u` flag both refuse it outright. The escape itself is portable, so
	// only the adjacency is refused, and only when the "-" is a range operator
	// rather than the literal hyphen a class may end with.
	if s.inClass && shorthandClassEscapes[c] && isRangeHyphenAt(s.p, s.i+2) {
		return false
	}
	s.i++ // the escaped character is consumed, never re-read as syntax
	return true
}

// insideClass judges an unescaped byte of a bracket expression. Parentheses and
// braces are literals here.
func (s *patternScan) insideClass() bool {
	switch s.p[s.i] {
	case '-':
		return !s.rangeIntoShorthandClass()
	case '[':
		// A literal '[' inside a class — EXCEPT when it opens a POSIX name.
		// "[:alpha:]" is a character class to RE2 and the literal characters
		// ":alph" to JavaScript: both compile, and they then match different
		// strings. Checking only at the start of the class (the earlier rule)
		// missed every position but the first, which is where a pattern like
		// "^[a[:alpha:]]+$" slipped through and produced three different
		// answers from the three SDKs.
		return !strings.HasPrefix(s.p[s.i:], "[:")
	case ']':
		s.inClass = false
	}
	return true
}

// rangeIntoShorthandClass is the mirror of the case in escape: "[a-\w]".
func (s *patternScan) rangeIntoShorthandClass() bool {
	p, i := s.p, s.i
	return isRangeHyphenAt(p, i) && i+2 < len(p) && p[i+1] == '\\' && shorthandClassEscapes[p[i+2]]
}

// outsideClass judges an unescaped byte outside every bracket expression.
func (s *patternScan) outsideClass() bool {
	switch s.p[s.i] {
	case '[':
		return s.openClass()
	case ']':
		// An unmatched ']' is a literal to RE2 and a syntax error to ajv.
		return false
	case '(':
		return s.openGroup()
	case '{':
		return s.repeat()
	case '}':
		// Every well-formed quantifier is stepped over by repeat, so a "}" reached
		// here closes nothing. RE2 and Python read it as a literal and ECMA-262
		// under the `u` flag refuses it outright — the same split the unmatched
		// "]" rule above exists for, so it gets the same answer. A literal brace
		// is written "\}", which the alphabet admits.
		return false
	}
	return true
}

func (s *patternScan) openClass() bool {
	s.inClass = true
	// A ']' immediately after the opening bracket (or after a leading '^') is
	// a literal in POSIX and an empty class in ECMA — engines disagree about
	// whether that even compiles, so the whole shape is refused.
	rest := strings.TrimPrefix(s.p[s.i+1:], "^")
	if strings.HasPrefix(rest, "]") || rest == "" {
		return false
	}
	return !strings.HasPrefix(s.p[s.i:], "[[:")
}

func (s *patternScan) openGroup() bool {
	if s.i+1 >= len(s.p) || s.p[s.i+1] != '?' {
		return true // a plain capturing group
	}
	// Everything spelled "(?..." is refused except the non-capturing group,
	// which is the only one all three engines write the same way. That covers
	// lookaround "(?=" "(?!" "(?<=" "(?<!", the atomic group "(?>", inline
	// flags "(?i)", and the named group whose spelling differs ("(?<n>" in
	// ECMA, "(?P<n>" in Go).
	if s.i+2 >= len(s.p) || s.p[s.i+2] != ':' {
		return false
	}
	s.i += 2
	return true
}

// repeat judges a counted repeat. A quantifier whose bound is absent or enormous
// parts the engines: ajv reads a bare "{" as a literal where RE2 errors, and RE2
// caps a repeat count that the other two expand.
func (s *patternScan) repeat() bool {
	n := quantifierLen(s.p[s.i:])
	if n == 0 {
		return false
	}
	s.i += n - 1 // consume through the closing brace
	return true
}

// hasNestedQuantifier reports whether the pattern quantifies a group whose body can
// itself repeat or branch — the shape that makes a backtracking engine explore
// exponentially many ways to match one input.
//
// This is the OTHER half of the catastrophic-backtracking answer, and the half that
// was missing. Excluding lookaround and backreferences removes one family; nested
// quantifiers need neither, and every classic form — (a+)+, (a|a)*, ([a-z]+)*,
// (?:a*)* — sits comfortably inside the rest of the alphabet. Go is safe regardless
// because RE2 does not backtrack, but Python and JavaScript are not, and a timer
// cannot rescue them: a regex spin holds CPython's interpreter and blocks Node's
// event loop, so the bound has to be static or it does not exist.
//
// The test is deliberately coarse — a quantified group whose body contains any of
// `* + ? { |`. Deciding whether a particular body is genuinely ambiguous is not
// decidable in general, and the conservative answer costs an author a rewrite while
// the permissive one costs a service its availability. Simple repetition still
// works: `(?:ab)+` is admitted, `(?:a|ab)+` is not.
func hasNestedQuantifier(p string) bool {
	inClass := false
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			i++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '(':
			if !inClass && quantifiesRepeatingGroup(p, i) {
				return true
			}
		}
	}
	return false
}

// quantifiesRepeatingGroup reports whether the group opening at open is quantified
// and has a body that can repeat or branch.
func quantifiesRepeatingGroup(p string, open int) bool {
	body, after, ok := groupBody(p, open)
	if !ok {
		return false
	}
	// A non-capturing group's "?:" is syntax, not content — reading it as
	// content would flag every "(?:...)+" as nested.
	body = strings.TrimPrefix(body, "?:")
	return isQuantifier(p, after) && strings.ContainsAny(stripEscapes(body), "*+?{|")
}

// groupBody returns the text between the parenthesis at open and its match, plus the
// index just past the closing parenthesis.
func groupBody(p string, open int) (body string, after int, ok bool) {
	depth, inClass := 0, false
	for i := open; i < len(p); i++ {
		switch p[i] {
		case '\\':
			i++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '(':
			if !inClass {
				depth++
			}
		case ')':
			if inClass {
				continue
			}
			depth--
			if depth == 0 {
				return p[open+1 : i], i + 1, true
			}
		}
	}
	return "", 0, false
}

// isQuantifier reports whether a repetition operator starts at i.
func isQuantifier(p string, i int) bool {
	if i >= len(p) {
		return false
	}
	switch p[i] {
	case '*', '+', '?', '{':
		return true
	}
	return false
}

// stripEscapes removes escaped characters so an escaped metacharacter (`\+`) is not
// read as a quantifier.
func stripEscapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// maxPortableRepeat is the largest {n,m} bound admitted. RE2 refuses a repeat count
// over 1000 outright while the other two engines expand it, so a larger bound is a
// pattern one SDK compiles and another does not.
const maxPortableRepeat = 1000

// quantifierLen reports the length of the counted repeat starting at s, including its
// closing brace, or 0 if s does not open one every engine reads the same way. A "{"
// that opens no valid quantifier is refused rather than treated as a literal, because
// whether it IS a literal is precisely what the engines disagree about.
//
// It returns a LENGTH rather than a bool so the caller can consume the whole "{n,m}".
// That is what lets an unmatched "}" be refused: once every well-formed quantifier is
// stepped over, a "}" the scan still reaches closes nothing.
//
// The first bound must be present. "a{,5}" is the shape that forced this: RE2 reads it
// as the five literal characters and Python reads it as a repeat of zero to five, so
// both engines compile the pattern and then disagree about which payloads match it,
// with nothing logged. The empty part is still allowed AFTER the comma, because "{n,}"
// is the ordinary open-ended repeat and every engine agrees on it.
func quantifierLen(s string) int {
	end := strings.IndexByte(s, '}')
	if end < 0 {
		return 0
	}
	body := s[1:end]
	if body == "" {
		return 0
	}
	for i, part := range strings.SplitN(body, ",", 2) {
		if part == "" {
			if i == 0 {
				return 0 // "{,5}" — two engines, two readings
			}
			continue // "{n,}" is well formed
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > maxPortableRepeat {
			return 0
		}
	}
	return end + 1
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
