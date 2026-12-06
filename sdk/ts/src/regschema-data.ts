// The bounds on the registration_data payload a client sends (see regschema.ts).

import canonicalize from "canonicalize";
import { utf8Bytes } from "./base64url.ts";
import { maxRegistrationSchemaDepth } from "./regschema-limits.ts";

/**
 * maxRegistrationDataBytes bounds a submitted registration_data payload, measured as
 * its RFC 8785 canonical JSON encoding.
 *
 * The UNIT has to be named, and that is the whole point of this constant. Every other
 * cap in this module is over bytes a party actually served; registration_data is not
 * served as bytes at all — it arrives as a decoded google.protobuf.Struct — so "16KB"
 * means nothing until an encoding is chosen, and two implementations choosing privately
 * is the disagreement this module exists to remove. JCS is the choice because all three
 * SDKs already compute it for the signing primitive, and because it pins number
 * formatting: a payload carrying 1e300 is seven bytes to one renderer and three hundred
 * to another.
 *
 * It bounds WORK, not storage. The schema's own caps bound the schema; nothing bounded
 * the payload the schema is applied to, and validation cost is roughly the schema's cost
 * multiplied by the elements in the payload — a subschema under `items` is counted once
 * by maxRegistrationSchemaEvaluations and evaluated once per element.
 */
export const maxRegistrationDataBytes = 16384;

/**
 * maxRegistrationDataMembers bounds the number of members at the TOP LEVEL of a
 * payload. Top level rather than recursive, deliberately: nested bulk is already bounded
 * by the byte cap, and a recursive count would refuse a small document that merely
 * nests, which a business entity legitimately does (an address is an object).
 */
export const maxRegistrationDataMembers = 64;

/**
 * maxRegistrationDataDepth bounds how deeply a submitted registration_data payload may
 * nest, counting JSON containers so a bare `{}` is depth 1. Same number and same counting
 * rule as maxRegistrationSchemaDepth, because it is the same question asked of the other
 * document.
 *
 * It exists because without it the ANSWER depended on the reader's runtime rather than on
 * the payload. Canonicalising walks the payload recursively, and where that walk runs out
 * of stack differs by language and even by interpreter version — one port refused a
 * payload past about five hundred containers on one Python and accepted nine hundred on
 * the next, while this one and Go accepted every depth tried. A static bound checked
 * first turns that into one verdict every implementation reaches.
 */
export const maxRegistrationDataDepth = maxRegistrationSchemaDepth;

/**
 * RegistrationDataVerdict is the outcome of checking a submitted registration_data
 * payload. The tokens are the Go oracle's vocabulary verbatim.
 *
 * "no_verdict" is Go's zero value and is never returned here; it is in the vocabulary
 * because the corpus carries the whole vocabulary.
 */
export const registrationDataVerdicts = [
	"no_verdict",
	"accepted",
	"too_large",
	"too_many_members",
	"too_deep",
	"uncanonicalizable",
] as const;

export type RegistrationDataVerdict = (typeof registrationDataVerdicts)[number];

/**
 * registrationDataDepth returns how many JSON containers the payload nests, counting the
 * payload object itself as the first. A scalar is a value, not a container, so
 * `{"a":"x"}` nests one — the same rule the schema side applies, where the count is of a
 * document's opening braces and brackets and nothing else.
 *
 * Only containers are pushed, so every frame on the stack is one and the count needs no
 * test at the far end. The walk is ITERATIVE: it runs before the depth bound is known to
 * hold, so it is the one walk that must survive any input.
 */
function registrationDataDepth(data: Record<string, unknown>): number {
	const isContainer = (v: unknown): boolean => Array.isArray(v) || (v !== null && typeof v === "object");
	let deepest = 0;
	const stack: Array<{ node: unknown; depth: number }> = [{ node: data, depth: 1 }];
	for (let top = stack.pop(); top !== undefined; top = stack.pop()) {
		const { node, depth } = top;
		if (depth > deepest) deepest = depth;
		// No need to walk past the bound: the answer is already decided, and a payload
		// deep enough to matter is also deep enough to be expensive to finish walking.
		if (depth > maxRegistrationDataDepth) return depth;
		let children: readonly unknown[] = [];
		if (Array.isArray(node)) children = node;
		else if (node !== null && typeof node === "object") children = Object.values(node);
		for (const child of children) {
			if (isContainer(child)) stack.push({ node: child, depth: depth + 1 });
		}
	}
	return deepest;
}

/**
 * checkRegistrationData bounds a submitted registration_data payload.
 *
 * `data` is the decoded object. A null/undefined or empty payload is accepted: sending
 * no business data is a matter for the published schema's `required` list, not for a
 * size bound.
 *
 * This runs BEFORE RegistrationSchema.validate, for the same reason the schema's own
 * size cap runs before the schema is parsed: the bound exists to stop work, so it has to
 * precede the work. An Exchange refuses an over-bound payload outright — a malformed
 * request rather than a schema failure, so NOT
 * REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA, which names non-conformance to
 * a published schema and applies only when one is published.
 */
export function checkRegistrationData(data: Record<string, unknown> | null | undefined): RegistrationDataVerdict {
	const obj = data ?? {};
	// Members first: it is a length check, and it bounds the document the canonical
	// encoding below then has to walk.
	if (Object.keys(obj).length > maxRegistrationDataMembers) return "too_many_members";
	// Depth SECOND, and before anything walks the payload recursively. The check is
	// iterative for that reason: a recursive one would hit the very limit it exists to
	// keep the caller away from, throwing while discovering that the payload is too deep.
	if (registrationDataDepth(obj) > maxRegistrationDataDepth) return "too_deep";
	let jcs: string | undefined;
	try {
		jcs = canonicalize(obj);
	} catch {
		// The reachable case is a non-finite number, which JSON cannot represent and
		// this canonicalizer throws on. It is a verdict rather than an exception because
		// this face, like the rest of the registration surface, does not throw.
		return "uncanonicalizable";
	}
	if (jcs === undefined) return "uncanonicalizable";
	// BYTES, not UTF-16 code units: the cap is over the canonical encoding, and a
	// non-ASCII member name costs more than one unit per character.
	if (utf8Bytes(jcs).length > maxRegistrationDataBytes) return "too_large";
	return "accepted";
}
