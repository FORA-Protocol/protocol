// What a delivery edge's refusal says. A delivery edge that answers and says no writes a
// small JSON object naming its own refusal token; this module reads that token out of the
// body, bounded, and promotes it to the protocol's typed reason when the protocol records
// one for it. The delivery fetch (content.ts) calls it for an answer outside 2xx that is not
// a redirect.

import { concat } from "../src/concat.ts";
import { retrievalAuthFailureDetail } from "../src/errordetail.ts";
import { MAX_BODY_DEPTH, rawNestingDepth } from "../src/jsondepth.ts";
import { ForaCallError } from "./errors.ts";

/** How much of a refusal body is read before the edge's reason is parsed out of it. The
 * payload is a small JSON object; anything past this is not a refusal that can be
 * interpreted. */
const MAX_ERROR_BODY_BYTES = 4 << 10;

/**
 * The shape a refusal token may have.
 *
 * The body this is read from is written by the host just fetched from, and the value is
 * promoted over this SDK's own classification. Unchecked, a publisher could answer any
 * 4 KiB of text and have it render as though the SDK had said it. Anything that is not
 * token-shaped falls back to the failure class, which the SDK does own.
 */
const EDGE_REASON_TOKEN = /^[a-z][a-z0-9_]{0,63}$/;

/** The ErrorDetail domain for a refusal by a delivery edge. It is the failing surface,
 * not the fetched resource: the field is a stable grouping key for tooling, so it names
 * the tier that refused. */
const EDGE_ERROR_DOMAIN = "fora.v1.Edge";

// edgeRefusal builds the failure for an edge that answered and said no, promoting the
// edge's own refusal token to a typed protocol reason when the vocabularies line up.
//
// The detail is SYNTHESIZED here rather than received: a delivery edge answers a small
// JSON object, not a protobuf. Its domain names the delivery edge as the failing SURFACE
// — a stable grouping, matching the value the cross-language error-detail corpus already
// uses for this reason block. Deliberately not the fetched URL: domain mirrors
// google.rpc.ErrorInfo.domain so generic tooling can group errors, and a per-URL value
// has unbounded cardinality and groups nothing.
export async function edgeRefusal(
	op: string,
	status: number,
	body: AsyncIterable<Uint8Array>,
	headers: Headers,
): Promise<ForaCallError> {
	const token = await edgeReason(body);
	const init = {
		kind: "refused" as const,
		op,
		status,
		headers,
		...(token !== "" ? { reason: token } : {}),
	};
	if (token === "") return new ForaCallError(init);
	const detail = retrievalAuthFailureDetailOrUndefined(token);
	return new ForaCallError(detail !== undefined ? { ...init, detail } : init);
}

/** The edge's refusal token, mapped to its typed reason.
 *
 * The two vocabularies are separate on purpose — the edge is a code-capable worker with
 * no protobuf runtime, so it answers a string — and `fora.proto` records which token each
 * enum value stands for, beside the value. This table IS that record; it is not derived
 * from the enum's own spelling, and deriving it would be wrong: `expired` names
 * URL_EXPIRED, `pop_expired` names PROOF_EXPIRED, and neither is the enum suffix
 * lowercased. A port that computed the name instead of reading the record typed two of
 * the eleven tokens and silently dropped the rest.
 *
 * `missing_sig` is deliberately ABSENT rather than guessed at: both checkers emit it —
 * the signed-URL check for a missing `sig` parameter and the proof check for a missing
 * Signature header — and the enum has a distinct value for each, so the body does not say
 * which ran. An unmapped token still reaches the caller as the raw refusal string; only
 * the typed reason is withheld, which is the honest outcome when the wire cannot say
 * which failure occurred. The edge's parse-level tokens have no enum value at all. */
const EDGE_REASON_TOKENS: Readonly<Record<string, string>> = {
	// Signed-URL checks.
	expired: "RETRIEVAL_AUTH_FAILURE_REASON_URL_EXPIRED",
	missing_exp: "RETRIEVAL_AUTH_FAILURE_REASON_URL_EXPIRY_MISSING",
	signature_mismatch: "RETRIEVAL_AUTH_FAILURE_REASON_URL_SIGNATURE_MISMATCH",
	// Proof-of-possession checks.
	missing_agent_key: "RETRIEVAL_AUTH_FAILURE_REASON_AGENT_KEY_MISSING",
	keyid_mismatch: "RETRIEVAL_AUTH_FAILURE_REASON_KEYID_MISMATCH",
	thumbprint_mismatch: "RETRIEVAL_AUTH_FAILURE_REASON_THUMBPRINT_MISMATCH",
	pop_missing_created: "RETRIEVAL_AUTH_FAILURE_REASON_PROOF_CREATED_MISSING",
	pop_missing_exp: "RETRIEVAL_AUTH_FAILURE_REASON_PROOF_EXPIRY_MISSING",
	pop_expired: "RETRIEVAL_AUTH_FAILURE_REASON_PROOF_EXPIRED",
	pop_sig_invalid: "RETRIEVAL_AUTH_FAILURE_REASON_PROOF_SIGNATURE_INVALID",
};

// retrievalAuthFailureDetailOrUndefined promotes an edge token to the typed reason when
// the protocol records one for it, and answers undefined otherwise. The edge's vocabulary
// and the protocol's are deliberately separate, and this is the single place they meet.
function retrievalAuthFailureDetailOrUndefined(token: string) {
	const named = EDGE_REASON_TOKENS[token];
	if (named === undefined) return undefined;
	try {
		return retrievalAuthFailureDetail(EDGE_ERROR_DOMAIN, `delivery refused: ${token}`, named as never);
	} catch {
		return undefined;
	}
}

// edgeReason pulls the edge's own refusal token out of a rejection body. The edge answers
// {"error": "...", "reason": "..."} on a binding failure; anything else yields "".
//
// Bounded at the same depth the response reader bounds, and for the same reason: the two
// JSON clients must answer one thing for a document neither of them wrote. The 4 KiB cap
// above does not bound the nesting — 4 KiB of "[" nests four thousand deep — and Python's
// parser raises out of a reader that promises a value at a depth that varies by release.
//
// A body past the bound yields "" rather than a new failure: the fetch has already been
// refused by the edge, and the token is the one part of that refusal the SDK does not own.
// Falling back to the failure class is what this reader already answers for any body it
// cannot interpret.
async function edgeReason(body: AsyncIterable<Uint8Array>): Promise<string> {
	let text: string;
	try {
		text = await readText(body, MAX_ERROR_BODY_BYTES);
	} catch {
		return "";
	}
	if (rawNestingDepth(text) > MAX_BODY_DEPTH) return "";
	try {
		const payload: unknown = JSON.parse(text);
		const reason =
			typeof payload === "object" && payload !== null ? (payload as Record<string, unknown>).reason : undefined;
		return typeof reason === "string" && EDGE_REASON_TOKEN.test(reason) ? reason : "";
	} catch {
		return "";
	}
}

async function readText(body: AsyncIterable<Uint8Array>, maxBytes: number): Promise<string> {
	const chunks: Uint8Array[] = [];
	let total = 0;
	for await (const chunk of body) {
		if (total >= maxBytes) break;
		const take = chunk.subarray(0, maxBytes - total);
		total += take.length;
		chunks.push(take);
	}
	return new TextDecoder().decode(concat(chunks, total));
}
