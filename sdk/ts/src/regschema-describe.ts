// How a validation failure is worded and clamped for the wire (see regschema.ts).

import type { ErrorObject } from "ajv/dist/2020.js";
import { maxRegistrationFieldErrorPathLen, maxRegistrationFieldErrorTextLen } from "./regschema-limits.ts";
import { authoredPatternSource } from "./regschema-pattern.ts";

// Keywords whose constraint is a single schema-side bound worth stating verbatim.
const boundKeywords = new Set([
	"exclusiveMaximum",
	"exclusiveMinimum",
	"maxContains",
	"maxItems",
	"maxLength",
	"maxProperties",
	"maximum",
	"minContains",
	"minItems",
	"minLength",
	"minProperties",
	"minimum",
	"multipleOf",
	"pattern",
]);

// Keywords whose constraint has no short value-free rendering, so the text names
// the rule instead. `enum` and `const` omit the allowed values: they come off the
// schema and would be safe, but they can be long and are not needed to act.
// `additionalProperties` omits the offending member NAMES, which come off the
// PAYLOAD — a member name an operator chose is as much their data as its value.
const fixedText: Record<string, string> = {
	additionalProperties: "additional properties are not allowed",
	allOf: "must match every branch of allOf",
	anyOf: "must match at least one branch of anyOf",
	const: "must equal the value the schema fixes",
	contains: "must contain a matching item",
	dependentRequired: "dependentRequired",
	enum: "must be one of the values the schema enumerates",
	not: "must not match the schema under not",
	oneOf: "must match exactly one branch of oneOf",
	propertyNames: "property name does not match propertyNames",
	uniqueItems: "items must be unique",
};

/**
 * clampPointer keeps a pointer inside the wire's length bound WITHOUT truncating
 * it. A pointer cut mid-token addresses a different member — or none — so an
 * over-long one degrades to the longest ANCESTOR that fits.
 */
export function clampPointer(pointer: string): string {
	// CODE POINTS, not UTF-16 code units. protovalidate's string.max_len counts
	// characters, and Go and Python both count them — so measuring `.length` here made
	// this port clamp a pointer the other two left whole, and a pointer of 201 astral
	// characters degraded all the way to the empty string, naming the root object where
	// the others named the failing member.
	const chars = [...pointer];
	if (chars.length <= maxRegistrationFieldErrorPathLen) return pointer;
	for (let i = chars.length - 1; i > 0; i--) {
		if (chars[i] === "/" && i <= maxRegistrationFieldErrorPathLen) return chars.slice(0, i).join("");
	}
	return "";
}

/**
 * clampText keeps the constraint text inside the wire's bound. The field also has
 * a minimum of one character, so an empty description becomes a generic one rather
 * than a message the contract would reject.
 */
export function clampText(text: string): string {
	if (!text) return "does not conform to the published schema";
	// CODE POINTS, for the same reason as clampPointer — and here a UTF-16 slice could
	// also cut through a surrogate pair, emitting a lone surrogate where Go emits valid
	// UTF-8. The wire counts characters; so does this.
	const chars = [...text];
	if (chars.length <= maxRegistrationFieldErrorTextLen) return text;
	return chars.slice(0, maxRegistrationFieldErrorTextLen).join("");
}

/**
 * describe turns a failure into (keyword, constraint text).
 *
 * It reads ONLY the constraint side. Ajv's own `error.message` is never used,
 * because it quotes the offending value for several keywords, and the wire
 * contract forbids a refusal from carrying the submitted value back out.
 */
export function describe(error: ErrorObject): { keyword: string; text: string } {
	const keyword = error.keyword || "schema";
	const params = error.params as Record<string, unknown>;
	if (keyword === "required") {
		// The name comes off the SCHEMA's required list, not off the payload — the
		// value that failed is precisely the value that is absent.
		const missing = params.missingProperty;
		return {
			keyword,
			text: typeof missing === "string" ? `required: ${missing}` : "required",
		};
	}
	if (keyword === "type") {
		const want = params.type;
		const wanted = Array.isArray(want) ? want : [want];
		return { keyword, text: `must be of type ${wanted.join(" or ")}` };
	}
	if (keyword === "pattern") {
		// The AUTHOR's pattern, not this port's corrected copy: an operator reading a
		// refusal should see the regex their Exchange published.
		return { keyword, text: `pattern: ${authoredPatternSource(String(params.pattern))}` };
	}
	if (boundKeywords.has(keyword)) {
		// The bound comes off the schema, so naming it leaks nothing and is the one
		// piece of detail that makes a refusal actionable.
		const want = params.limit ?? params.pattern ?? params.multipleOf;
		return { keyword, text: `${keyword}: ${String(want)}` };
	}
	const fixed = fixedText[keyword];
	if (fixed !== undefined) return { keyword, text: fixed };
	// Anything the table does not name still reports the keyword that failed, which
	// is enough to act on and carries nothing off the payload by construction.
	return { keyword, text: `does not satisfy ${keyword}` };
}
