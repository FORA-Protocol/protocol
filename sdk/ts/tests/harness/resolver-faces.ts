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
 * with what it threw, if anything, for the assertion message. Each resolver reads through
 * the transport the SDK builds, trusting the run's test CA (`ca`), at the clock `now`. A key
 * handed out must be `key`. Any throw is a refusal, read by the token it carries: one with
 * no token is "refused:", which matches no row. A face the corpus does not name throws. */
export async function faceOutcome(
	face: string,
	origin: Peer,
	now: () => number,
	key: KeyPair,
): Promise<[outcome: string, failure: unknown]> {
	const opts = { ca: origin.trust, now };
	let handedOut: Promise<Uint8Array | undefined>;
	switch (face) {
		case "wba_key_resolver":
			handedOut = createWBAKeyResolver(opts).resolve(key.thumbprint, origin.url);
			break;
		case "offer_key_resolver":
			handedOut = createCachedOfferKeyResolver(opts).resolve(origin.host);
			break;
		default:
			throw new Error(`face ${face} is neither resolver`);
	}
	const err = await rejection(handedOut);
	if (err !== undefined) return [outcomeOf(false, refusalReason(err)), err];
	expect(await handedOut, `${face}: the listed key`).toEqual(key.pub);
	return [ACCEPTED, undefined];
}
