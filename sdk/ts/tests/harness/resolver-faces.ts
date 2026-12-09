// The resolver faces a directory-reading corpus row names, and the outcome of resolving a
// key through one.

import { expect } from "vitest";
import { createCachedOfferKeyResolver, createWBAKeyResolver, type FetchLike } from "../../resolvers/edge.ts";
import { rejection } from "./client.ts";
import { ACCEPTED, refusalOutcome } from "./corpus.ts";
import type { KeyPair } from "./keys.ts";
import type { Peer } from "./peers.ts";

/** The corpus outcome of resolving `key`, which `origin`'s directory lists, through the
 * resolver `face` a directory-reading row names: wba_key_resolver or offer_key_resolver. A
 * key handed out must be `key`; a refusal is read by the token it carries. */
export async function faceOutcome(
	face: string,
	origin: Peer,
	opts: { fetch: FetchLike; now: () => number },
	key: KeyPair,
): Promise<string> {
	const handedOut =
		face === "wba_key_resolver"
			? createWBAKeyResolver(opts).resolve(key.thumbprint, origin.url)
			: createCachedOfferKeyResolver(opts).resolve(origin.host);
	const err = await rejection(handedOut);
	if (err !== undefined) return refusalOutcome(err);
	expect(await handedOut, `${face}: the listed key`).toEqual(key.pub);
	return ACCEPTED;
}
