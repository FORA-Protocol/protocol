// The strict check's engine: null-normalization, the cross-field rules, and the refusal
// type. It imports no validator compiler, so a program that checks one message with its
// precompiled validator (gen/ts/strict/<message>.ts) carries that message and nothing
// else. ./strict.ts is the check by message name, built on this module; the description
// of what the strict check is lives there.

import type { StrictMessage, StrictValidator } from "../../../gen/ts/strict/types.ts";
import { crossFieldRuleIds, hasCrossFieldRules } from "./crossfield.ts";

export type { StrictMessage, StrictValidator } from "../../../gen/ts/strict/types.ts";

type Node = Record<string, unknown>;

function isNode(v: unknown): v is Node {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

const DEFS_PREFIX = "#/$defs/";

/** One message instance the cross-field rules are checked on. */
interface Found {
	message: string;
	path: string;
	value: Node;
}

/**
 * normalize returns a copy of `instance` with null members of message objects removed,
 * guided by the schema, and collects every message instance whose type carries
 * cross-field rules. A key the schema does not declare is kept, so the schema refuses it.
 */
function normalize(instance: unknown, node: unknown, defs: Node, path: string, found: Found[]): unknown {
	if (!isNode(node)) return instance;
	const ref = node.$ref;
	if (typeof ref === "string" && ref.startsWith(DEFS_PREFIX)) {
		const name = ref.slice(DEFS_PREFIX.length);
		const target = defs[name];
		const out = normalizeMessage(instance, target, defs, path, found);
		if (isNode(instance) && isNode(target)) recordCrossFieldInstance(name, path, out as Node, found);
		return out;
	}
	if (Array.isArray(instance) && node.items !== undefined) {
		return instance.map((item, i) => normalize(item, node.items, defs, `${path}/${i}`, found));
	}
	const properties = node.properties;
	if (isNode(properties)) return normalizeMessage(instance, node, defs, path, found);
	const values = node.additionalProperties;
	if (isNode(instance) && isNode(values)) {
		const out: Node = {};
		for (const [k, v] of Object.entries(instance)) {
			setMember(out, k, normalize(v, values, defs, `${path}/${k}`, found));
		}
		return out;
	}
	// A Struct, a Value, a scalar or an enum: left exactly as it arrived.
	return instance;
}

function normalizeMessage(instance: unknown, node: unknown, defs: Node, path: string, found: Found[]): unknown {
	if (!isNode(instance) || !isNode(node)) return instance;
	const properties = isNode(node.properties) ? node.properties : {};
	const out: Node = {};
	for (const [k, v] of Object.entries(instance)) {
		if (v === null && Object.hasOwn(properties, k)) continue;
		setMember(out, k, normalize(v, properties[k], defs, `${path}/${k}`, found));
	}
	return out;
}

/** Collects `value`, a normalized message of the type `name`, when that type carries cross-field rules. */
function recordCrossFieldInstance(name: string, path: string, value: Node, found: Found[]): void {
	const bare = name.slice(name.lastIndexOf(".") + 1);
	if (hasCrossFieldRules(bare)) found.push({ message: bare, path, value });
}

function setMember(target: Node, name: string, value: unknown): void {
	Object.defineProperty(target, name, { value, enumerable: true, writable: true, configurable: true });
}

/** A message the strict contract does not accept. Peer of Go helpers.ErrStrictViolation
 * and Python StrictViolationError. */
export class StrictViolation extends Error {
	/** The fully-qualified name of the message the payload was checked as. */
	readonly messageName: string;
	/** The shared reason token (sdk/parity/reasons.json) this error reports. */
	readonly reasonToken = "strict_violation";
	/** Why it was refused: the location and the schema's complaint, or the cross-field
	 * rules it breaks. */
	readonly violation: string;

	constructor(messageName: string, violation: string, options?: { cause?: unknown }) {
		super(`${messageName} is refused by the strict contract: ${violation}`, options);
		this.name = "StrictViolation";
		this.messageName = messageName;
		this.violation = violation;
	}
}

/** The location and the complaint of the first error a validator reported. */
function schemaComplaint(validate: StrictValidator): string {
	const first = validate.errors?.[0];
	const where = first?.instancePath === "" || first === undefined ? "(root)" : first.instancePath;
	const extra =
		first?.keyword === "additionalProperties"
			? ` (${JSON.stringify((first.params as { additionalProperty?: string }).additionalProperty)})`
			: "";
	return `${where} ${first?.message ?? "does not match"}${extra}`;
}

/**
 * violationOf says why `raw` is not a `message` the strict contract accepts, checked with
 * `validate`, a validator compiled from `schema`: the location and the schema's
 * complaint, or the cross-field rules it breaks. Undefined when it is accepted. Null
 * members of message objects are removed first, guided by `schema`.
 */
export function violationOf(
	raw: unknown,
	message: string,
	schema: Readonly<Record<string, unknown>>,
	validate: StrictValidator,
): string | undefined {
	const { normalized, found } = walked(raw, message, schema);
	if (!validate(normalized)) return schemaComplaint(validate);
	return firstViolation(found);
}

/**
 * crossFieldViolationOf says which cross-field rule `raw`, a `message`, breaks, and where:
 * the rules of the proto that no per-field schema expresses, checked on the message itself
 * and on every nested message that carries any, found by walking `schema`, the message's
 * strict schema. Nothing else is checked: an unknown field is not a violation here, so a
 * request a newer client builds is judged by the rules alone. Undefined when none is broken.
 */
export function crossFieldViolationOf(
	raw: unknown,
	message: string,
	schema: Readonly<Record<string, unknown>>,
): string | undefined {
	return firstViolation(walked(raw, message, schema).found);
}

/** `raw` with its null members removed, guided by `schema`, and every message in it that carries cross-field rules. */
function walked(
	raw: unknown,
	message: string,
	schema: Readonly<Record<string, unknown>>,
): { normalized: unknown; found: Found[] } {
	const defs = isNode(schema.$defs) ? schema.$defs : {};
	const found: Found[] = [];
	const normalized = normalizeMessage(raw, schema, defs, "", found);
	if (isNode(raw) && isNode(schema)) recordCrossFieldInstance(message, "", normalized as Node, found);
	return { normalized, found };
}

/** The first cross-field rule a found message breaks, with its location, or undefined. */
function firstViolation(found: readonly Found[]): string | undefined {
	for (const f of found) {
		const violated = crossFieldRuleIds(f.message, f.value);
		if (violated.length > 0) {
			return `${f.path === "" ? "(root)" : f.path} violates cross-field rule(s) ${violated.join(", ")}`;
		}
	}
	return undefined;
}

/** strictViolationOf is violationOf with a message's precompiled check. */
export function strictViolationOf(raw: unknown, strict: StrictMessage): string | undefined {
	return violationOf(raw, strict.message, strict.schema, strict.validate);
}

/** checkStrictOf throws StrictViolation unless `payload` passes `strict`, a message's
 * precompiled check. */
export function checkStrictOf(payload: unknown, strict: StrictMessage): void {
	const problem = strictViolationOf(payload, strict);
	if (problem !== undefined) throw new StrictViolation(strict.message, problem);
}
