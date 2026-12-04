// The keyword scan of a registration schema: the dialect, the references, the patterns (see regschema.ts).

import { registrationSchemaDialect, type SchemaVerdict } from "./regschema-limits.ts";
import { isSafeSchemaPattern } from "./regschema-pattern.ts";

// Keywords whose value is arbitrary JSON DATA rather than a subschema. Their
// contents are never read as keywords, so a `const` carrying a "$ref" member is
// data. Their nesting is still bounded, by the lexical depth scan over the raw bytes.
export const nonSchemaKeywords = new Set(["const", "default", "enum", "examples"]);

// Keywords that map NAMES to subschemas. Their child keys are property or
// definition names rather than keywords: {"properties": {"$ref": {...}}} declares
// a property called "$ref", not a reference.
export const schemaMapKeywords = new Set([
	"properties",
	"patternProperties",
	"$defs",
	"definitions",
	"dependentSchemas",
]);

export const referenceKeywords = ["$ref", "$dynamicRef", "$recursiveRef"] as const;

/** The 2020-12 identifier in the two spellings that name the same dialect. */
function isDialect(value: string): boolean {
	return value === registrationSchemaDialect || value === `${registrationSchemaDialect}#`;
}

/**
 * CODE POINT comparison, matching Go's byte order over UTF-8 and Python's ordering
 * over str.
 *
 * `a < b` compares UTF-16 code units, which is NOT the same order: a surrogate pair
 * (U+10000 and above) begins with 0xD800-0xDBFF and therefore sorts before U+E000-
 * U+FFFF, where the other two languages sort it after. That difference is not
 * cosmetic here — the scan answers with the first fault it finds, so key order
 * decides the verdict.
 */
export function cmp(a: string, b: string): number {
	const ac = Array.from(a, (ch) => ch.codePointAt(0) ?? 0);
	const bc = Array.from(b, (ch) => ch.codePointAt(0) ?? 0);
	const n = Math.min(ac.length, bc.length);
	for (let i = 0; i < n; i++) {
		const x = ac[i] ?? 0;
		const y = bc[i] ?? 0;
		if (x !== y) return x < y ? -1 : 1;
	}
	return ac.length - bc.length;
}

/**
 * Object keys in CODE POINT order.
 *
 * JavaScript's default sort compares UTF-16 code units, which orders an astral
 * character BEFORE U+FFFF where Go and Python order it after. Because the scan
 * answers with the FIRST fault it finds, that difference changed the compile verdict:
 * a document with two faults under two keys answered `remote_ref` here and
 * `wrong_dialect` in the other two.
 */
export function sortedKeys(o: Record<string, unknown>): string[] {
	return Object.keys(o).sort(cmp);
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Per-object rules, in the fixed order a document breaking two must answer. */
function checkKeywords(obj: Record<string, unknown>): SchemaVerdict {
	const dialect = obj.$schema;
	if (typeof dialect === "string" && !isDialect(dialect)) return "wrong_dialect";
	for (const keyword of referenceKeywords) {
		const ref = obj[keyword];
		// A same-document reference starts at the document root ("#/$defs/x") or at
		// an anchor in it ("#name"). Anything else names a resource this document
		// does not carry, and resolving it is the fetch the contract forbids.
		if (typeof ref === "string" && !ref.startsWith("#")) return "remote_ref";
	}
	const pattern = obj.pattern;
	if (typeof pattern === "string" && !isSafeSchemaPattern(pattern)) return "unsafe_pattern";
	// patternProperties states its regexes as KEYS, so they are checked here rather
	// than by the generic pattern branch above.
	const patternProperties = obj.patternProperties;
	if (isPlainObject(patternProperties)) {
		for (const key of sortedKeys(patternProperties)) {
			if (!isSafeSchemaPattern(key)) return "unsafe_pattern";
		}
	}
	return "accepted";
}

/**
 * Walk a keyword whose child object maps NAMES to subschemas. The child's keys are
 * property or definition names, never keywords, so only its values are read as
 * schemas.
 */
function scanSchemaMap(child: unknown): SchemaVerdict {
	if (!isPlainObject(child)) {
		// Not the shape the keyword takes; walk it generically rather than guess. An
		// invalid schema is the compiler's to reject.
		return scan(child);
	}
	for (const name of sortedKeys(child)) {
		const verdict = scan(child[name]);
		if (verdict !== "accepted") return verdict;
	}
	return "accepted";
}

/**
 * Walk the decoded document once, enforcing the dialect, reference and pattern
 * rules. Depth is NOT its business — rawNestingDepth owns that bound and has
 * already run, which is what lets this walk recurse freely. The first failure
 * decides.
 */
export function scan(node: unknown): SchemaVerdict {
	if (Array.isArray(node)) {
		for (const item of node) {
			const verdict = scan(item);
			if (verdict !== "accepted") return verdict;
		}
		return "accepted";
	}
	if (!isPlainObject(node)) return "accepted";

	const own = checkKeywords(node);
	if (own !== "accepted") return own;
	// Sorted so a document with two faults answers the same way on every run and in
	// every language.
	for (const key of sortedKeys(node)) {
		// A non-schema keyword's value is DATA. Its contents are not read as keywords
		// at all, so a `const` carrying a "$ref" member is a value a payload may equal
		// rather than a reference to resolve.
		if (nonSchemaKeywords.has(key)) continue;
		const child = node[key];
		const verdict = schemaMapKeywords.has(key) ? scanSchemaMap(child) : scan(child);
		if (verdict !== "accepted") return verdict;
	}
	return "accepted";
}

// --- work bound -----------------------------------------------------------------
