// Checking a request before it is sent and an answer after it arrives, under the wire naming policy.

import { parseWire, WireNamingError } from "../../../gen/ts/wire/base.ts";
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
 * Whether a request is checked against its generated schema before it is signed and sent.
 * "strict" is the default; a caller that means to probe a server with a deliberately
 * invalid message turns it off.
 *
 * DELIBERATELY STRICTER THAN GO, which defaults to ValidationOff. These two SDKs are the
 * ones handed to external partners, so catching a missing recipient or idempotency key
 * before anything is signed is worth more here than matching the oracle's default. It
 * costs nothing in safety: the Exchange enforces the same rules whatever this says, and
 * the answer coming back is validated either way.
 *
 * And it is a SMALLER check than the Go client's, not an equal one: the generated schema
 * carries field-level rules, while the cross-field CEL rules stay server-authoritative.
 * "Strict" does not mean the same thing in the two places.
 */
export type Validation = "strict" | "off";

/**
 * validateRequest refuses a request the protocol would reject anyway, before it costs a
 * signature and a round trip.
 *
 * The check is FIELD-level, which is what the generated schema carries: the cross-field
 * CEL rules stay server-authoritative, so this is a smaller check than the Go client's
 * protovalidate interceptor, not an equal one. What it does catch is the common case — a
 * required recipient or idempotency key left unset — where the server's only possible
 * answer is a refusal.
 *
 * The validated value is DISCARDED and the caller's own object is what gets sent: a parse
 * fills declared defaults, and sending those would put fields on the wire the caller never
 * set.
 */
export function validateRequest(
	op: string,
	message: unknown,
	schema: { safeParse: (v: unknown) => { success: boolean; data?: unknown } },
	validation: Validation,
): void {
	if (validation === "off") return;
	if (!parseUnderWirePolicy(op, message, schema).success) {
		throw malformed(op, new Error("request failed its generated schema; the server could only refuse it"));
	}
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
