// The replay check every server verify face runs over an injected store: the store's
// interface, the nonce a verified signature is recorded under, how long the store must keep
// it, and the two-phase check. The SDK owns the control flow and no state: the application
// supplies the store, and the SDK says how long each nonce must be kept. The L1 verifiers
// (verifyParsedSignature, verifyAgentBinding) are pure and take no store; the faces that
// hold one call checkReplay. Port of sdk/go/connectserver verify.go's replay phase.

import { stdBase64 } from "../src/base64url.ts";

/**
 * The injected replay-nonce store (mirrors Go core.ReplayStore). The SDK ships NO default:
 * replay state lives entirely in the injected implementation, and every server face requires
 * one. `seenNonce` is the read-only first phase; `seenOrAdd` is the commit phase (resolves
 * true if the nonce was already present) and carries how long the store must keep a nonce it
 * records, in seconds: the time left until the signature expires, so a signature that lives
 * longer than the store's own window cannot be replayed once the store forgot it.
 */
export interface ReplayStore {
	seenNonce(nonce: string): Promise<boolean>;
	seenOrAdd(nonce: string, ttlSeconds: number): Promise<boolean>;
}

/** Throws a TypeError unless `store` is a replay store. A face that has none is a programmer
 * error, surfaced as one rather than as a verdict: a verifier without a store would accept a
 * signature it already accepted. */
export function requireReplayStore(store: unknown): asserts store is ReplayStore {
	const held = store as Partial<ReplayStore> | null | undefined;
	if (typeof held?.seenNonce !== "function" || typeof held.seenOrAdd !== "function") {
		throw new TypeError("a replay store is required: pass one with seenNonce and seenOrAdd");
	}
}

/** What a replay check records one verified signature under: its keyid and when it expires. */
export interface ReplayEntry {
	keyid: string;
	signature: Uint8Array<ArrayBuffer>;
	/** The signature's expires parameter, unix seconds. */
	expires: number;
}

/** The replay nonce, mirroring connectserver.replayNonce: keyid + NUL + STANDARD-base64 of
 * the signature bytes, so neither part can forge the boundary and the value is independent of
 * incidental wire whitespace. */
export function replayNonce(keyid: string, signature: Uint8Array<ArrayBuffer>): string {
	return `${keyid}\u0000${stdBase64(signature)}`;
}

/** How long a store keeps the nonce of a signature expiring at `expires`, in seconds: until
 * the last second the verifier accepts it has passed (expiry is inclusive to the second), and
 * at least one second. `nowSec` is the verifier's clock. */
export function replayTTLSeconds(expires: number, nowSec: number): number {
	return Math.max(1, expires - nowSec + 1);
}

/**
 * checkReplay runs the two-phase replay check over `entries`, in order: a read-only pass that
 * refuses the request when any nonce was already recorded, then a commit pass that records
 * them all and refuses one a concurrent request recorded in between. A request refused
 * part-way therefore never burns the nonces of its other signatures. Resolves true for a
 * replay.
 */
export async function checkReplay(
	store: ReplayStore,
	entries: readonly ReplayEntry[],
	nowSec: number,
): Promise<boolean> {
	for (const entry of entries) {
		if (await store.seenNonce(replayNonce(entry.keyid, entry.signature))) return true;
	}
	for (const entry of entries) {
		const nonce = replayNonce(entry.keyid, entry.signature);
		if (await store.seenOrAdd(nonce, replayTTLSeconds(entry.expires, nowSec))) return true;
	}
	return false;
}
