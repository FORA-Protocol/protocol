// Checking a request before it is sent and an answer after it arrives, under the wire naming policy.

import { parseWire, WireNamingError } from "../../../gen/ts/wire/base.ts";
import { crossFieldViolation } from "../src/strict.ts";
import { ForaCallError, malformed } from "./errors.ts";

/**
 * NOT_CANONICAL_WIRE_NAMING is the reason a peer's answer is refused for spelling its
 * field names the wrong way.
 *
 * It is the SDK's own verdict rather than a token the peer sent, which is the one place
 * that happens: the peer's failure IS that it did not speak the contract, so there is no
 * refusal of its own to carry. Go never produces it — it speaks binary proto, and
 * protojson accepts both spellings on the way in — so this is a value only the JSON
 * clients can observe, not a divergence in the shared failure taxonomy.
 */
export const NOT_CANONICAL_WIRE_NAMING = "not_canonical_wire_naming";

/**
 * validateRequest refuses a request the protocol would reject anyway, before it costs a
 * signature and a round trip. Every request goes through it: there is no way to turn it off.
 *
 * The check is the field-level rules the generated schema carries (a required recipient or
 * idempotency key left unset, where the server's only possible answer is a refusal) and the
 * proto's cross-field rules, which the Go client's protovalidate interceptor holds a request
 * to as well.
 *
 * The validated value is DISCARDED and the caller's own object is what gets sent: a parse
 * fills declared defaults, and sending those would put fields on the wire the caller never
 * set.
 */
export function validateRequest(
	op: string,
	message: unknown,
	schema: { safeParse: (v: unknown) => { success: boolean; data?: unknown } },
	name: string,
): void {
	if (!parseUnderWirePolicy(op, message, schema).success) {
		throw malformed(op, new Error("request failed its generated schema; the server could only refuse it"));
	}
	refuseCrossField(op, message, name, "request");
}

/**
 * refuseCrossField refuses, as `malformed`, a `message` of the type `name` that breaks a
 * cross-field rule of the proto, which no per-field schema expresses, on the message itself or on
 * a message nested in it: the check the Go client's validator makes with the rules in the
 * contract. `what` says whether it is the request or the answer that breaks one. It is not the
 * strict check: a field the contract does not describe is not a violation here.
 */
export function refuseCrossField(op: string, message: unknown, name: string, what: "request" | "answer"): void {
	const violation = crossFieldViolation(message, name);
	if (violation !== undefined) throw malformed(op, new Error(`${what} breaks the contract: ${violation}`));
}

/**
 * parseMessage validates one answer against its generated schema, after refusing a
 * non-canonical spelling. The schema owns the field names, the enum NAME strings and the
 * proto3 omit-unpopulated shape; nothing about the message is decided here.
 */
export function parseMessage<T>(
	op: string,
	raw: unknown,
	schema: { safeParse: (v: unknown) => { success: boolean; data?: unknown } },
): T {
	const parsed = parseUnderWirePolicy<T>(op, raw, schema);
	if (!parsed.success) {
		throw malformed(op, new Error("peer answer failed its generated schema"));
	}
	return parsed.data;
}

/**
 * parseUnderWirePolicy runs the generated schema seam and turns its one refusal into this
 * tier's typed failure.
 *
 * The wire policy — a null means the field has no value, and the lowerCamelCase
 * json_name alias is refused at every depth — belongs to the schemas, so it lives with
 * them in gen/ts/wire/base.ts and this tier only names what a refusal MEANS to a caller.
 * Every parse of a generated schema in this SDK goes through here; a bare `safeParse`
 * would skip the policy, which the no-direct-parse guard is there to catch.
 */
function parseUnderWirePolicy<T>(
	op: string,
	raw: unknown,
	schema: { safeParse: (v: unknown) => { success: boolean; data?: unknown } },
): { success: true; data: T } | { success: false } {
	try {
		return parseWire<T>(schema, raw);
	} catch (cause) {
		if (cause instanceof WireNamingError) {
			throw new ForaCallError({
				kind: "malformed",
				op,
				reason: NOT_CANONICAL_WIRE_NAMING,
				cause,
			});
		}
		throw cause;
	}
}
