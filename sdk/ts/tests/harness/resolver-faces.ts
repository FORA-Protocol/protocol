// The resolver faces a directory-reading corpus row names, and the outcome of resolving a
// key through one.

import { expect } from "vitest";
import { createCachedOfferKeyResolver, createWBAKeyResolver } from "../../resolvers/index.ts";
import { refusalReason } from "../../src/refusal.ts";
import { rejection } from "./client.ts";
import { ACCEPTED, outcomeOf } from "./corpus.ts";
import type { KeyPair } from "./keys.ts";
import type { Peer } from "./peers.ts";

/** The corpus outcome of resolving `key`, which `origin`'s directory lists, through the
 * resolver `face` a directory-reading row names, wba_key_resolver or offer_key_resolver,
 * at the clock `now`, with what it threw, if anything, for the assertion message
 * (faceResolver, faceVerdict). */
export async function faceOutcome(
	face: string,
	origin: Peer,
	now: () => number,
	key: KeyPair,
): Promise<[outcome: string, failure: unknown]> {
	return await faceVerdict(face, key, faceResolver(face, origin, now, key));
}

/** A resolve of `key`, which `origin`'s directory lists, through one resolver of `face`, so
 * a test can resolve again with the same resolver after moving the clock `now`. Each
 * resolver reads through the transport the SDK builds, trusting the run's test CA (`ca`). A
 * face the corpus does not name throws. */
export function faceResolver(
	face: string,
	origin: Peer,
	now: () => number,
	key: KeyPair,
): () => Promise<Uint8Array | undefined> {
	const opts = { ca: origin.trust, now };
	switch (face) {
		case "wba_key_resolver": {
			const wba = createWBAKeyResolver(opts);
			return () => wba.resolve(key.thumbprint, origin.url);
		}
		case "offer_key_resolver": {
			const offer = createCachedOfferKeyResolver(opts);
			return () => offer.resolve(origin.host);
		}
		default:
			throw new Error(`face ${face} is neither resolver`);
	}
}

/** The corpus outcome of one `resolve`, with what it threw, if anything. A key handed out
 * must be `key`. Any throw is a refusal, read by the token it carries: one with no token is
 * "refused:", which matches no row. */
export async function faceVerdict(
	face: string,
	key: KeyPair,
	resolve: () => Promise<Uint8Array | undefined>,
): Promise<[outcome: string, failure: unknown]> {
	const handedOut = resolve();
	const err = await rejection(handedOut);
	if (err !== undefined) return [outcomeOf(false, refusalReason(err)), err];
	expect(await handedOut, `${face}: the listed key`).toEqual(key.pub);
	return [ACCEPTED, undefined];
}
