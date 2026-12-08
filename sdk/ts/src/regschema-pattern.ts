// The `pattern` alphabet of a registration schema: what a pattern may use, and the correction
// that makes one mean the same under the SDK's engine and the Go oracle's (see regschema.ts).

// Escape letters every engine spells the same way AND reads the same way. This is an
// ALLOWLIST, and that is the point: the set of escapes the three engines disagree
// about is open-ended, so enumerating it means adding an entry every time somebody
// finds another one. See isSafeSchemaPattern for the full argument.
const portableEscapes = new Set("dDwWnrtfv".split(""));

// The regex metacharacters an author escapes to mean the character itself. Every
// engine accepts these — they are the characters that NEED escaping, so no dialect can
// refuse them. Escaping anything else is an "identity escape", and this port is the
// one that refuses those: ajv compiles every pattern with the `u` flag
// (`unicodeRegExp` defaults to true), under which ECMA-262 rejects `\-`, `\a` and the
// rest outright while RE2 and Python accept them.
const portableSyntaxEscapes = new Set("$()*+./?[\\]^{|}".split(""));

// The escapes standing for a SET of characters rather than one. A set cannot be the
// endpoint of a range, and the engines disagree about whether saying so ("[\w-x]") is
// an error or a reinterpretation.
const shorthandClassEscapes = new Set("dDwW".split(""));

/** One unit of a bracket- and escape-aware scan of a pattern: an escape (the backslash and the
 * character it escapes) or a single character, with its index and whether it sits inside a
 * character class. A "[" is reported from outside the class it opens, a "]" from inside the
 * class it closes. */
interface PatternUnit {
	at: number;
	text: string;
	inClass: boolean;
}

function* patternUnits(pattern: string, from = 0): Generator<PatternUnit> {
	let inClass = false;
	for (let i = from; i < pattern.length; i++) {
		const escaped = pattern[i] === "\\";
		const text = escaped ? pattern.slice(i, i + 2) : (pattern[i] as string);
		yield { at: i, text, inClass };
		if (escaped) i++;
		else if (text === "[") inClass = true;
		else if (text === "]") inClass = false;
	}
}

/**
 * correctedPatternSource rewrites one author-written regex into a source that means the
 * SAME thing here as it does in RE2 and in Python's `re`.
 *
 * One correction, and it is this port's turn to make one: `.` excludes only `\n` in RE2
 * and in Python, and excludes all four line terminators in ECMA-262, so `^.$` against a
 * carriage return conformed in the other two SDKs and violated here. Refusing `.` would
 * gut a construct that appears in most real patterns, so the odd one out is corrected
 * instead — exactly what the Python port already does for `$`, which matches before a
 * trailing newline there and nowhere else.
 *
 * The scan is bracket- and escape-aware: a `.` inside a character class is already a
 * literal dot, and an escaped `\.` is a literal everywhere.
 */
export function correctedPatternSource(pattern: string): string {
	let out = "";
	for (const unit of patternUnits(pattern)) out += unit.text === "." && !unit.inClass ? "[^\n]" : unit.text;
	return out;
}

/**
 * authoredPatternSource recovers the author's own text from a corrected source, for a
 * refusal an operator reads.
 *
 * The rewrite is reversed rather than tracked alongside, which is exact in the direction
 * that matters: an author who wrote `.` sees `.` back. It is not a round trip in the
 * other direction — an author who wrote `[^\n]` also sees `.` — but the two are the same
 * set of characters once corrected, and `.` is overwhelmingly the form people write. The
 * refusal prose is validator-defined by contract and deliberately not pinned by the
 * shared corpus, so an equivalent spelling is within what that contract allows.
 */
export function authoredPatternSource(pattern: string): string {
	return pattern.split("[^\n]").join(".");
}

/**
 * hexEscapeLen reports the length of a `\xHH` escape at `i`, or 0 if there is not one
 * there. Exactly two hex digits: `\x41` is read the same by all three engines, while
 * the brace form `\x{41}` is an RE2 spelling the other two refuse and a short `\x4` is
 * refused by all three.
 */
function hexEscapeLen(pattern: string, i: number): number {
	if (pattern[i] !== "\\" || pattern[i + 1] !== "x" || i + 3 >= pattern.length) return 0;
	if (!/^[0-9a-fA-F]{2}$/.test(pattern.slice(i + 2, i + 4))) return 0;
	return 4;
}

/**
 * isRangeHyphenAt reports whether the character at `i` is a "-" acting as a range
 * operator inside a bracket expression, rather than the literal hyphen a class may
 * end with ("[a-z-]").
 */
function isRangeHyphenAt(pattern: string, i: number): boolean {
	return pattern[i] === "-" && i + 1 < pattern.length && pattern[i + 1] !== "]";
}

/**
 * The largest {n,m} bound admitted. RE2 refuses a repeat count over 1000 outright
 * while the other two engines expand it, so a larger bound is a pattern one SDK
 * compiles and another does not.
 */
/**
 * The largest {n,m} bound admitted. RE2 refuses a repeat count over 1000 outright while
 * the other two engines expand it, so a larger bound is a pattern one SDK compiles and
 * another does not. Exported so the parity suite can hold it against the corpus header:
 * it and the escape alphabet are the two values that decide which patterns this port
 * admits, and they were the two the suite did not check.
 */
export const maxPortableRepeat = 1000;

/**
 * The length of the counted repeat starting at `s`, including its closing brace, or 0
 * if `s` opens none that every engine reads the same way. A `{` that opens no valid
 * quantifier is refused rather than treated as a literal, because whether it IS a
 * literal is precisely what the engines disagree about.
 *
 * It returns a LENGTH rather than a boolean so the caller can consume the whole
 * `{n,m}`. That is what lets an unmatched `}` be refused: once every well-formed
 * quantifier is stepped over, a `}` the scan still reaches closes nothing.
 *
 * The first bound must be present. `a{,5}` is the shape that forced this: RE2 reads it
 * as the five literal characters and Python reads it as a repeat of zero to five, so
 * both compile the pattern and then disagree about which payloads match it, with
 * nothing logged. The empty part is still allowed AFTER the comma, because `{n,}` is
 * the ordinary open-ended repeat and every engine agrees on it.
 *
 * The body is split on EVERY comma, not with a limit. `String.split`'s second argument
 * caps the result array and DISCARDS the remainder, where Go's SplitN and Python's
 * maxsplit keep it in the last element — so `"1,2,3".split(",", 2)` was `["1","2"]`
 * here and `["1", "2,3"]` there, and this port alone admitted `a{1,2,3}`.
 */
function quantifierLen(s: string): number {
	const end = s.indexOf("}");
	if (end < 0) return 0;
	const body = s.slice(1, end);
	if (body === "") return 0;
	const parts = body.split(",");
	if (parts.length > 2) return 0;
	for (const [i, part] of parts.entries()) {
		if (part === "") {
			if (i === 0) return 0; // "{,5}" — two engines, two readings
			continue; // "{n,}" is well formed
		}
		if (!/^[0-9]+$/.test(part)) return 0;
		if (Number(part) > maxPortableRepeat) return 0;
	}
	return end + 1;
}

/** The text between the parenthesis at `open` and its match, plus the index past it. */
function groupBody(p: string, open: number): { body: string; after: number } | null {
	let depth = 0;
	for (const unit of patternUnits(p, open)) {
		if (unit.inClass) continue;
		if (unit.text === "(") depth++;
		else if (unit.text === ")") {
			depth--;
			if (depth === 0) return { body: p.slice(open + 1, unit.at), after: unit.at + 1 };
		}
	}
	return null;
}

/** Remove escaped characters so an escaped metacharacter is not read as a quantifier. */
function stripEscapes(s: string): string {
	let out = "";
	for (let i = 0; i < s.length; i++) {
		if (s[i] === "\\") {
			i++;
			continue;
		}
		out += s[i];
	}
	return out;
}

/**
 * Whether the pattern quantifies a group whose body can itself repeat or branch — the
 * shape that makes a backtracking engine explore exponentially many ways to match one
 * input.
 *
 * This is the half of the catastrophic-backtracking answer that excluding lookaround
 * and backreferences does not cover: nested quantifiers need neither, and every
 * classic form — `(a+)+`, `(a|a)*`, `([a-z]+)*`, `(?:a*)*` — sits comfortably inside
 * the rest of the alphabet. It has to be STATIC: a regex spin blocks this runtime's
 * event loop, so no timer here could stop one.
 *
 * Deliberately coarse — a quantified group whose body contains any of `* + ? { |`.
 * Deciding whether a particular body is genuinely ambiguous is not decidable in
 * general, and the conservative answer costs an author a rewrite while the permissive
 * one costs a service its availability.
 */
function hasNestedQuantifier(p: string): boolean {
	for (const unit of patternUnits(p)) {
		if (unit.inClass || unit.text !== "(") continue;
		const found = groupBody(p, unit.at);
		if (found === null) continue;
		// A non-capturing group's "?:" is syntax, not content.
		const body = found.body.startsWith("?:") ? found.body.slice(2) : found.body;
		const next = p[found.after];
		if ((next === "*" || next === "+" || next === "?" || next === "{") && /[*+?{|]/.test(stripEscapes(body))) {
			return true;
		}
	}
	return false;
}

/** Where a safety scan stands after one step: the index of the next unit, and whether it is in a class. */
interface ScanPosition {
	next: number;
	inClass: boolean;
}

/** The step over the escape at `i`, or undefined when the pattern is refused there. */
function escapeStep(p: string, i: number, inClass: boolean): ScanPosition | undefined {
	// A trailing backslash is not a pattern any engine compiles.
	if (i + 1 >= p.length) return undefined;
	// The whole \xHH is consumed, never re-read as syntax.
	if (hexEscapeLen(p, i) > 0) return { next: i + 4, inClass };
	const escaped = p[i + 1] as string;
	if (!portableEscapes.has(escaped) && !portableSyntaxEscapes.has(escaped)) return undefined;
	// A range whose endpoint is a shorthand CLASS rather than a character —
	// "[\w-x]". RE2 reads it as a range and compiles; Python and this runtime
	// under the `u` flag both refuse it. Only the adjacency is refused.
	if (inClass && shorthandClassEscapes.has(escaped) && isRangeHyphenAt(p, i + 2)) return undefined;
	// The escaped character is consumed, never re-read as syntax.
	return { next: i + 2, inClass };
}

/** The step over the "[" at `i`, or undefined when the pattern is refused there. */
function openBracketStep(p: string, i: number, inClass: boolean): ScanPosition | undefined {
	if (inClass) {
		// A literal "[" inside a class — EXCEPT when it opens a POSIX name.
		// "[:alpha:]" is a character class to RE2 and the literal characters
		// ":alph" here: both compile, then match different strings.
		return p.startsWith("[:", i) ? undefined : { next: i + 1, inClass };
	}
	let rest = p.slice(i + 1);
	if (rest.startsWith("^")) rest = rest.slice(1);
	// "]" straight after the opening bracket is a literal in POSIX and an
	// empty class in ECMA; the engines disagree about whether it compiles.
	if (rest.startsWith("]") || rest === "") return undefined;
	if (p.startsWith("[[:", i)) return undefined;
	return { next: i + 1, inClass: true };
}

/** The step over the character at `i`, outside any class, or undefined when it is refused. */
function outsideClassStep(p: string, i: number): ScanPosition | undefined {
	const ch = p[i];
	if (ch === "(") {
		if (p[i + 1] !== "?") return { next: i + 1, inClass: false };
		// Everything spelled "(?..." is refused except the non-capturing
		// group, the only one all three engines write the same way.
		return p[i + 2] === ":" ? { next: i + 3, inClass: false } : undefined;
	}
	if (ch === "{") {
		const consumed = quantifierLen(p.slice(i));
		// Consumed through the closing brace.
		return consumed === 0 ? undefined : { next: i + consumed, inClass: false };
	}
	// Every well-formed quantifier was stepped over above, so a "}" reached here
	// closes nothing. RE2 and Python read it as a literal and ECMA-262 under the
	// `u` flag refuses it outright — the same split the unmatched "]" rule exists
	// for, so it gets the same answer. A literal brace is written "\}", which the
	// alphabet admits.
	return ch === "}" ? undefined : { next: i + 1, inClass: false };
}

/** The step over the unit at `i`, or undefined when the pattern is refused there. */
function patternStep(p: string, i: number, inClass: boolean): ScanPosition | undefined {
	const ch = p[i];
	if (ch === "\\") return escapeStep(p, i, inClass);
	// The mirror of the escape case: "[a-\w]".
	if (
		ch === "-" &&
		inClass &&
		isRangeHyphenAt(p, i) &&
		p[i + 1] === "\\" &&
		shorthandClassEscapes.has(p[i + 2] ?? "")
	) {
		return undefined;
	}
	if (ch === "[") return openBracketStep(p, i, inClass);
	// An unmatched "]" is a literal to RE2 and a syntax error here.
	if (ch === "]") return inClass ? { next: i + 1, inClass: false } : undefined;
	return inClass ? { next: i + 1, inClass } : outsideClassStep(p, i);
}

/**
 * isSafeSchemaPattern reports whether a `pattern` uses only constructs all three SDK
 * languages express identically, and none that make a backtracking engine explode.
 *
 * Draft 2020-12 patterns are ECMA-262, and the three SDKs run three different engines
 * over them. Two distinct failures follow, and this function answers only the first.
 *
 * Some constructs one engine cannot express at all — RE2 has no lookaround, this
 * runtime has no inline flags — so no care at the call site reconciles them and they
 * are refused here. Others every engine compiles and then reads DIFFERENTLY: `\d` is
 * Unicode-aware in Python and ASCII here and in RE2, and Python's `$` also matches
 * before a trailing newline. Those are not refused — they appear in almost every real
 * pattern — they are corrected in the port that diverges, which is Python.
 *
 * The escape rule is an ALLOWLIST rather than a list of the divergent escapes, because
 * the divergent set is open-ended: two successive reviews found new counterexamples by
 * trying, which is the signature of a rule stated from the wrong side. The portable set
 * is small, closed and checkable, and the corpus carries it as data.
 *
 * The last rule is about availability rather than agreement: a quantified group whose
 * body can repeat or branch is refused, because that is what makes backtracking
 * catastrophic and no timer here could stop one.
 */
export function isSafeSchemaPattern(pattern: string): boolean {
	let at: ScanPosition | undefined = { next: 0, inClass: false };
	while (at !== undefined && at.next < pattern.length) at = patternStep(pattern, at.next, at.inClass);
	// An unclosed class is a literal "[" to RE2 and a syntax error here.
	if (at === undefined || at.inClass) return false;
	return !hasNestedQuantifier(pattern);
}
