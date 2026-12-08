// The acceptance-corpus rows as the inputs the SDK's acceptance faces take.

import { utf8Bytes } from "@fora-protocol/sdk-l1/base64url";
import { expect } from "vitest";
import type { AcceptanceInput, RequestAcceptanceInput } from "../../src/acceptance.ts";
import { renderAcceptance, renderRequestAcceptance, signPayload } from "../../src/acceptance-render.ts";
import { b64urlToBytes, ed25519Verifies, hexToBytes } from "./keys.ts";

/** The requester columns both acceptance corpora carry. */
export type AcceptanceRequester = { requester_id: string; requester_domain: string; idempotency_key: string };
/** The signature columns both acceptance corpora carry. */
export type AcceptanceSigned = { canonical_jcs: string; signature_hex: string; pubkey_b64: string; seed_hex: string };

/** The offer-acceptance input a row of acceptance-vectors.json describes. */
export function offerInput(row: AcceptanceRequester & { offer_sig: string }) {
	return {
		offerSig: row.offer_sig,
		requesterId: row.requester_id,
		requesterDomain: row.requester_domain,
		idempotencyKey: row.idempotency_key,
	};
}

/** The request-acceptance input a row of request-acceptance-vectors.json describes. */
export function requestInput(row: AcceptanceRequester & { items: { offer_sig: string; exchange: string }[] }) {
	return {
		items: row.items.map((i) => ({ offerSig: i.offer_sig, exchange: i.exchange })),
		requesterId: row.requester_id,
		requesterDomain: row.requester_domain,
		idempotencyKey: row.idempotency_key,
	};
}

/** Assert the row's recorded signature verifies over its recorded bytes, so a refusal of
 * them is a refusal of the requester alone. */
export async function expectTheRecordedSignatureVerifies(row: AcceptanceSigned): Promise<void> {
	const ok = await ed25519Verifies(
		b64urlToBytes(row.pubkey_b64),
		hexToBytes(row.signature_hex),
		utf8Bytes(row.canonical_jcs),
	);
	expect(ok).toBe(true);
}

// The twins of the acceptance signers that admit an empty requester, for a test proving that a
// verifier refuses what they produce. fora.proto requires an acceptance to name its requester:
// "A signer refuses to sign bytes that name an empty requester, and a verifier refuses an
// acceptance whose canonical bytes name one, even when the signature over those bytes verifies."
// The signers in src/acceptance.ts are that signer, so they cannot produce the one input a
// verifier's refusal is tested with. The four functions here render through the same canonical form
// and skip that single refusal, so an acceptance they sign is valid in every respect but the
// requester, and a verifier's refusal of it is attributable to that alone. The `refused` lists of
// acceptance-vectors.json and request-acceptance-vectors.json record what they produce. They are
// test support and ship in no package: a signer the protocol forbids does not belong where
// production code reaches it. Go's internal harness and Python's tests/harness are their twins.

/** Admits every requester, an empty one included. */
function anyRequester(): void {}

/** acceptancePayload without its refusal of an empty requesterId or requesterDomain. */
export function acceptancePayloadAnyRequester(input: AcceptanceInput): Uint8Array<ArrayBuffer> {
	return renderAcceptance(input, anyRequester);
}

/** signOfferAcceptance without its refusal of an empty requesterId or requesterDomain. */
export async function signOfferAcceptanceAnyRequester(input: AcceptanceInput, privateKey: CryptoKey): Promise<string> {
	return signPayload(acceptancePayloadAnyRequester(input), privateKey);
}

/** requestAcceptancePayload without its refusal of an empty requesterId or requesterDomain. */
export function requestAcceptancePayloadAnyRequester(input: RequestAcceptanceInput): Uint8Array<ArrayBuffer> {
	return renderRequestAcceptance(input, anyRequester);
}

/** signRequestAcceptance without its refusal of an empty requesterId or requesterDomain. */
export async function signRequestAcceptanceAnyRequester(
	input: RequestAcceptanceInput,
	privateKey: CryptoKey,
): Promise<string> {
	return signPayload(requestAcceptancePayloadAnyRequester(input), privateKey);
}
