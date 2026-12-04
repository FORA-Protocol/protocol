// The refusal matcher (ADR-005 `refused`): `expect(p).rejects.toBeRefused("reason")`. A refusal
// carries a reason token (sdk/parity/reasons.json), and a different token fails the test.

import { ForaCallError } from "../../client/errors.ts";

/** The reason token `refusal` carries: a ForaCallError's most specific reason, the `reason`
 * of an error that has one, or of a verdict that refused. Undefined when it carries none. */
export function refusalReason(refusal: unknown): string | undefined {
	if (refusal instanceof ForaCallError) return refusal.reasonOf();
	if (typeof refusal === "object" && refusal !== null) {
		const { reason, valid } = refusal as { reason?: unknown; valid?: unknown };
		if (typeof reason === "string" && valid !== true) return reason;
	}
	return undefined;
}

/** The matcher `expect.extend` registers as `toBeRefused`. The received value is the
 * refusal itself, or a function that throws it. */
export function toBeRefused(received: unknown, reason: string) {
	let refusal = received;
	if (typeof received === "function") {
		try {
			refusal = (received as () => unknown)();
		} catch (err) {
			refusal = err;
		}
	}
	const got = refusalReason(refusal);
	return {
		pass: got === reason,
		message: () =>
			got === undefined
				? `expected a refusal with reason ${reason}, got ${String(refusal)}`
				: `expected a refusal with reason ${reason}, got reason ${got}`,
	};
}
