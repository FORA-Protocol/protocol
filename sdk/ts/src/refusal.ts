// Refusal (ADR-002): the refusal that names its reason by a token from the
// conformance vocabulary, sdk/parity/reasons.json. TS port of the sdk/go oracle's
// helpers.RefusalError; Python's fora_sdk.RefusalError carries the same token, so a
// test or a corpus replay compares the reason by its token in every language.

/**
 * RefusalError is a refusal whose `reason` is a vocabulary token, for example
 * `"no_offer"`. Its `message` is the sentence that states the refusal, and its `cause`,
 * when given, the error that led to it.
 */
export class RefusalError extends Error {
	/** The vocabulary token. */
	readonly reason: string;
	constructor(reason: string, message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "RefusalError";
		this.reason = reason;
	}
}
