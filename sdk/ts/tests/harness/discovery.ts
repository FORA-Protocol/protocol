// A client that every call is answered with a discovery (ADR-005 `client` and `answer`).

import { VERB_ANSWER } from "./client.ts";
import { type ClientFixtures, clientAnswering } from "./clients.ts";
import type { Fixtures } from "./test.ts";

/** A discovery answer from `peer`, which each verb's default (not strict) read accepts,
 * carrying `members`. */
export const verbAnswer = (peer: { host: string }, members: Record<string, unknown> = {}) => ({
	...VERB_ANSWER,
	exchange: peer.host,
	...members,
});

/** A client of `exchange` whose every call is answered with a discovery of it carrying
 * `members`; each offer's key resolves to `publicKey` when one is given. */
export function discoveryClient(
	fx: ClientFixtures,
	members: Record<string, unknown>,
	publicKey?: Uint8Array<ArrayBuffer>,
) {
	const keys = publicKey === undefined ? {} : { resolveOfferKey: async () => publicKey };
	return clientAnswering(fx, verbAnswer(fx.peer, members), 200, keys);
}

/** discoveryClient for the Exchange fixture, carrying the members `members` makes of one offer
 * that Exchange signed. */
export async function offerDiscovery(
	fx: Pick<Fixtures, "exchange" | "client">,
	members: (offer: Record<string, unknown>) => Record<string, unknown>,
) {
	const { offer, publicKey } = await fx.exchange.offer();
	return discoveryClient({ peer: fx.exchange, client: fx.client }, members(offer), publicKey);
}
