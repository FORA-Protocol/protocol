// The refusal that carries a reason token (port of the Go oracle's helpers.RefusalError).
//
// A token comes from the shared reason vocabulary (sdk/parity/reasons.json in the protocol
// repository). Go and Python report the same token for the same refusal, so a conformance
// corpus records it once and every SDK's replay compares it as it is.

/** An operation refused, for the reason its `reason` token names. A face that reports a
 * refusal through its own error class carries the RefusalError as that error's `cause`,
 * so `instanceof` against the face's class still matches. */
export class RefusalError extends Error {
	/** The reason token, from the shared vocabulary. */
	readonly reason: string;

	constructor(reason: string, message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "RefusalError";
		this.reason = reason;
	}
}

/** The reason token of the first RefusalError in `err`'s cause chain (`err` itself, then
 * each `cause`), or "" when there is none. Port of the Go oracle's helpers.RefusalReason.
 * The walk stops at an error it has already seen, so a chain that cycles back on itself
 * ends it. It reads only the SDK's own refusal tokens; a client error's reasonOf() method
 * answers in its own vocabulary, the peer's token or the failure class, and does not
 * consult this one. */
export function refusalReason(err: unknown): string {
	const seen = new Set<unknown>();
	let cur: unknown = err;
	while (cur instanceof Error && !seen.has(cur)) {
		if (cur instanceof RefusalError) return cur.reason;
		const fixed = (cur as { reasonToken?: unknown }).reasonToken;
		if (typeof fixed === "string" && fixed !== "") return fixed;
		seen.add(cur);
		cur = cur.cause;
	}
	return "";
}
