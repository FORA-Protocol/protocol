// Safe validation of a published registration schema — TS port of the sdk/go
// oracle (helpers/regschema.go).
//
// An Exchange MAY publish AccountRegistration.data_schema in its fora.json: a JSON
// Schema describing the RegisterRequest.registration_data it expects. Two parties
// read that schema and MUST agree — the Exchange enforcing it on the way in, and a
// client pre-checking a payload before it signs and sends one. A payload that
// passes one and fails the other is the failure this module exists to remove, so
// the rules live in the SDK once rather than in each consumer's choice of library.
//
// The client's copy is the harder half: it arrives out of a THIRD PARTY's
// manifest, which makes a schema an attacker-influenced input reached before any
// signature is checked. Hence: no reference is resolved outside the document, the
// dialect is pinned to draft 2020-12, and size, depth and the `pattern` alphabet
// are bounded. The pattern rule is not only about backtracking — see
// isSafeSchemaPattern.
//
// Pure: bytes in, verdict out, no IO and no state. Byte-parity-guarded against the
// Go oracle by the shared vectors at
// sdk/go/helpers/testdata/registration-schema-vectors.json.

import { Ajv2020, type ErrorObject, type ValidateFunction } from "ajv/dist/2020.js";
import type { RegistrationFieldError as RegistrationFieldErrorShape } from "./errordetail.ts";
import { rawNestingDepth } from "./jsondepth.ts";
import { isRecord } from "./loose-object.ts";
import { RefusalError } from "./refusal.ts";
import { checkEvaluationCost } from "./regschema-cost.ts";
import { clampPointer, clampText, describe } from "./regschema-describe.ts";
import {
	maxRegistrationFieldErrors,
	maxRegistrationSchemaBytes,
	maxRegistrationSchemaDepth,
	type SchemaVerdict,
} from "./regschema-limits.ts";
import { correctedPatternSource } from "./regschema-pattern.ts";
import { cmp, nonSchemaKeywords, scan, schemaMapKeywords } from "./regschema-scan.ts";

// The wire shape is declared once, next to the refusal builder that consumes it, and
// re-exported here so a caller importing only this module still names one type.
// Re-declaring it would be a third copy of an L0 shape that gen/ts already generates,
// against reference-implementation ADR-020 §1: the L0 wire types are generated, single-source.
export type { RegistrationFieldError } from "./errordetail.ts";
export type { RegistrationDataVerdict } from "./regschema-data.ts";
export {
	checkRegistrationData,
	maxRegistrationDataBytes,
	maxRegistrationDataDepth,
	maxRegistrationDataMembers,
	registrationDataVerdicts,
} from "./regschema-data.ts";
export type { SchemaVerdict } from "./regschema-limits.ts";
export {
	maxRegistrationFieldErrorPathLen,
	maxRegistrationFieldErrors,
	maxRegistrationFieldErrorTextLen,
	maxRegistrationSchemaBytes,
	maxRegistrationSchemaDepth,
	maxRegistrationSchemaEvaluations,
	maxRegistrationSchemaRefHops,
	registrationSchemaDialect,
	schemaVerdicts,
} from "./regschema-limits.ts";
export { isSafeSchemaPattern, maxPortableRepeat } from "./regschema-pattern.ts";

/** One failure before it is narrowed to the wire's two-field shape. */
export interface SchemaViolation extends RegistrationFieldErrorShape {
	/**
	 * The failed keyword. The shared corpus pins THIS rather than the prose:
	 * `error` wording is validator-defined by contract, while the keyword is the
	 * same word in every JSON Schema library.
	 */
	keyword: string;
}

/**
 * correctRegexes returns a copy of the document with every regex-valued position
 * corrected.
 *
 * The walk mirrors the safety scan exactly, and for the same reasons: a `const` holds
 * DATA whose contents are never read as keywords, and `properties`/`$defs` map NAMES to
 * subschemas, so a property literally called "pattern" is a property name and not a
 * regex. Correcting the SOURCE rather than the matcher reaches every place ajv compiles
 * a regex — the `pattern` keyword, the `patternProperties` keys, and the matched-key
 * scans behind `additionalProperties` and `unevaluatedProperties` — including any a
 * later release adds.
 */
function correctRegexes(node: unknown): unknown {
	if (Array.isArray(node)) return node.map(correctRegexes);
	if (node === null || typeof node !== "object") return node;
	const out: Record<string, unknown> = {};
	for (const [key, child] of Object.entries(node as Record<string, unknown>)) {
		out[key] = correctedMember(key, child);
	}
	return out;
}

/** One member of a schema object, with the regexes under it corrected. */
function correctedMember(key: string, child: unknown): unknown {
	if (nonSchemaKeywords.has(key)) return child;
	if (key === "pattern" && typeof child === "string") return correctedPatternSource(child);
	const entries = child !== null && typeof child === "object" ? Object.entries(child as Record<string, unknown>) : [];
	if (key === "patternProperties" && child !== null && typeof child === "object") {
		// The regexes are the KEYS here, which is why correcting the matcher for the
		// `pattern` keyword alone would never reach them.
		return Object.fromEntries(entries.map(([k, v]) => [correctedPatternSource(k), correctRegexes(v)]));
	}
	if (schemaMapKeywords.has(key) && child !== null && typeof child === "object") {
		return Object.fromEntries(entries.map(([n, sub]) => [n, correctRegexes(sub)]));
	}
	return correctRegexes(child);
}

/**
 * isJsonBlank reports whether `bytes` carries nothing but JSON whitespace, which is
 * what "this Exchange publishes no data_schema" looks like in bytes.
 *
 * The definition is RFC 8259's and nothing wider: space, tab, carriage return and line
 * feed. It is deliberately NOT each language's idea of whitespace, because that is
 * three different sets — Go's `unicode.IsSpace` takes U+00A0 and U+3000, a Python
 * `bytes.strip()` takes neither, and this runtime's `String.trim` takes both. This gate
 * decides the ENFORCEMENT SWITCH: reading a document as blank means reading it as "no
 * schema published", which turns validation off.
 *
 * It asks the question over the BYTES rather than a decoded string, which matters most
 * here: `TextDecoder` strips a leading byte order mark, so decoding first made "mark
 * followed by a space" look blank and returned `not_published` — silently bypassing the
 * rule below that exists to refuse a mark, and turning enforcement off for a document
 * the other two SDKs call malformed.
 */
function isJsonBlank(bytes: Uint8Array): boolean {
	for (const b of bytes) {
		if (b !== 0x20 && b !== 0x09 && b !== 0x0d && b !== 0x0a) return false;
	}
	return true;
}

/**
 * A compiled, accepted data_schema. Immutable and safe to share, so a server
 * compiles the operator's schema once at start-up and a client caches one per
 * Exchange.
 */
export class RegistrationSchema {
	readonly #validate: ValidateFunction;

	constructor(validate: ValidateFunction) {
		this.#validate = validate;
	}

	/**
	 * Check a registration_data payload and name what failed. An empty array means
	 * the payload conforms.
	 *
	 * The result is ready for the refusal builder: `path` an RFC 6901 pointer
	 * relative to registration_data ("" addresses the whole object), `error` the
	 * violated CONSTRAINT and never the submitted value.
	 *
	 * The order is deterministic — entries are deduplicated by pointer and keyword,
	 * then sorted by both, before the list is capped. Three validators walk a
	 * failing document in three different orders, so an unsorted list is one no
	 * shared corpus could pin.
	 */
	validate(data: unknown): RegistrationFieldErrorShape[] {
		return this.violations(data).map(({ path, error }) => ({ path, error: clampText(error) }));
	}

	/**
	 * Returns when `data` conforms; otherwise throws a RefusalError with the token
	 * invalid_registration_data that counts the constraints it breaks. `validate` names them.
	 */
	check(data: unknown): void {
		const failures = this.validate(data);
		if (failures.length > 0) {
			throw new RefusalError(
				"invalid_registration_data",
				`registration_data breaks ${failures.length} constraint(s) of the data_schema`,
			);
		}
	}

	/**
	 * The whole answer, keyword included. `validate` narrows it to the wire's
	 * two-field shape; the parity suite reads it whole, because the corpus pins the
	 * keyword while `error` wording is validator-defined by contract.
	 */
	violations(data: unknown): SchemaViolation[] {
		const instance = data === null || data === undefined ? {} : data;
		if (this.#validate(instance)) return [];
		const errors = this.#validate.errors ?? [];

		// Drop any error that has descendants AT THE SAME INSTANCE: a composite
		// keyword (oneOf, anyOf, if) reports itself AND the branch failures underneath
		// it, while Go's oracle reports only the leaves.
		//
		// Both halves of the key are load-bearing. Keying on schemaPath alone — the
		// first version of this — dropped a composite failure at one member because an
		// UNRELATED error at a DIFFERENT member happened to sit under the same shared
		// subschema, so a genuinely failing member vanished from the refusal and the
		// operator was never told to fix it. A composite that failed with no branch
		// errors (oneOf matching two branches) is still a leaf and survives.
		// A composite is a leaf only when nothing beneath it failed. Nesting is read off
		// the schema path, and a $ref BREAKS that nesting: the branch's own failure is
		// reported under "#/$defs/..." rather than under the anyOf, so an anyOf whose
		// branches are ALL $refs looked childless and survived beside the real error.
		// "one of several defined formats" is an ordinary registration shape, so the
		// hop is recognised rather than assumed away.
		const leaves = errors.filter((e) => !errors.some((o) => o !== e && isBeneath(o, e)));

		const flat: SchemaViolation[] = [];
		const seen = new Map<string, number>();
		for (const error of leaves) {
			const { keyword, text } = describe(error);
			const path = clampPointer(error.instancePath);
			const key = `${path} ${keyword}`;
			const at = seen.get(key);
			if (at !== undefined) {
				// Where a key repeats, the lexicographically smallest text wins, so the
				// prose does not depend on which duplicate was walked first.
				const kept = flat[at];
				if (kept !== undefined && cmp(text, kept.error) < 0) kept.error = text;
				continue;
			}
			seen.set(key, flat.length);
			flat.push({ path, keyword, error: text });
		}
		flat.sort((a, b) => (a.path === b.path ? cmp(a.keyword, b.keyword) : cmp(a.path, b.path)));
		return flat.slice(0, maxRegistrationFieldErrors);
	}
}

// The keywords that fail as a WHOLE because every branch under them failed. Their own
// error adds nothing an operator can act on once the branch failures are reported, so
// it survives only when nothing beneath it did.
const branchComposites = new Set(["anyOf", "oneOf"]);

/**
 * isBeneath reports whether error `o` sits under error `e`, so that `e` is a composite
 * whose real cause is already reported and not a leaf.
 *
 * The schema-path test is the ordinary one. The composite test exists because a `$ref`
 * relocates the branch's failure out from under the composite — it is reported at the
 * definition it points to — leaving a nesting test nothing to match on.
 */
function isBeneath(o: ErrorObject, e: ErrorObject): boolean {
	if (o.instancePath !== e.instancePath) return false;
	if (o.schemaPath.startsWith(`${e.schemaPath}/`)) return true;
	return branchComposites.has(e.keyword) && !branchComposites.has(o.keyword);
}

/** The verdict the bytes of a published schema earn before any parse, or "accepted" when they earn none. */
function checkBytes(bytes: Uint8Array): SchemaVerdict {
	// Nothing to compile is its own answer, not a malformed document: an Exchange that
	// publishes no data_schema is the contract's ordinary case.
	if (isJsonBlank(bytes)) {
		return "not_published";
	}
	// Size first, on the bytes as served and before any parse: an oversized document
	// must not be decoded to find out that it was oversized.
	if (bytes.length > maxRegistrationSchemaBytes) return "too_large";
	// A byte order mark is refused. RFC 8259 forbids adding one and lets a parser ignore
	// one, so both policies conform and the choice had to be made once for all three
	// SDKs: TextDecoder strips it by default and Python's json.loads strips it from
	// bytes, while Go's parser does not — so the same document compiled in two SDKs and
	// was malformed in the third. Refusing is the side that keeps the size cap above
	// honest, since a stripped mark would make it count three bytes the schema does not
	// contain, and a mark is only valid at the start of a JSON text, never inside the
	// fora.json member this schema lives in.
	if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
		return "malformed";
	}
	// Depth SECOND, and still on the raw bytes — before the document is handed to a
	// JSON parser rather than after. Every parser across the three SDKs descends
	// recursively, and two of them abort on a deeply nested document in a way this
	// face cannot map onto a verdict (Python raises RecursionError, which is not the
	// exception a malformed document raises), so a check placed after the parse is
	// reached only for documents harmless enough to parse. Lexical counting needs no
	// recursion at all.
	if (rawNestingDepth(bytes) > maxRegistrationSchemaDepth) {
		return "too_deep";
	}
	return "accepted";
}

/**
 * compileRegistrationSchema checks a published data_schema against every rule and
 * compiles it.
 *
 * `raw` is the schema AS SERVED — the exact UTF-8 bytes of the data_schema member
 * in fora.json — because maxRegistrationSchemaBytes is defined over those bytes.
 *
 * The schema is null unless the verdict is "accepted". Nothing throws: every way
 * this can fail is a property of the schema, and both callers need to know WHICH.
 * They read the same refusal differently, and that difference is the contract. A
 * CLIENT pre-checking a payload treats any non-accepted verdict as "do not
 * pre-check" and sends anyway — the Exchange's enforcement is the deciding one, and
 * a client that refused here would block a payload the Exchange would have taken.
 * An EXCHANGE compiling its OWN configured schema treats the same verdict as an
 * operator misconfiguration, and must not advertise a schema it cannot enforce.
 */
export function compileRegistrationSchema(raw: Uint8Array | string): {
	schema: RegistrationSchema | null;
	verdict: SchemaVerdict;
} {
	const bytes = typeof raw === "string" ? new TextEncoder().encode(raw) : raw;
	const early = checkBytes(bytes);
	if (early !== "accepted") return { schema: null, verdict: early };
	let doc: unknown;
	try {
		// ignoreBOM: false is the default, spelled out for the Workers runtime types.
		doc = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes));
	} catch {
		return { schema: null, verdict: "malformed" };
	}
	// A JSON OBJECT and nothing else. 2020-12 admits a bare boolean as a schema, but
	// data_schema is a google.protobuf.Struct, which carries an object — so a boolean
	// cannot reach this face over the wire at all, and admitting one would pin
	// behaviour for a document the contract has no way to transport.
	if (!isRecord(doc)) {
		return { schema: null, verdict: "malformed" };
	}
	const verdict = scan(doc);
	if (verdict !== "accepted") return { schema: null, verdict };
	// The work bound, still before the library is involved. This is also where a
	// reference cycle and a same-document reference that resolves to nothing are
	// found, because counting the cost means following every reference to its target.
	const costVerdict = checkEvaluationCost(doc);
	if (costVerdict !== "accepted") return { schema: null, verdict: costVerdict };

	// strict:false because a published schema may legitimately carry keywords this
	// version of Ajv does not know, and the robustness principle applies to those
	// exactly as it does elsewhere in FORA. allErrors because a refusal names EVERY
	// offending member, not the first. validateFormats:false because format,
	// contentEncoding and contentMediaType stay ANNOTATIONS — the three languages'
	// libraries default differently, so leaving this to a default would make the
	// same document conform in one SDK and not in another.
	//
	// No loadSchema and no external resource is registered, deliberately: with none,
	// a reference this module's scan did not recognise fails closed at compile
	// instead of being fetched.
	const ajv = new Ajv2020({ strict: false, allErrors: true, validateFormats: false });
	try {
		// Every regex in the document, rewritten to mean here what it means in the other
		// two SDKs. This happens after every rule above, so what is scanned and bounded
		// as a schema is always the published document; only the copy handed to the
		// matcher carries the correction.
		const corrected = correctRegexes(doc);
		return {
			schema: new RegistrationSchema(ajv.compile(corrected as object)),
			verdict: "accepted",
		};
	} catch {
		return { schema: null, verdict: "uncompilable" };
	}
}
