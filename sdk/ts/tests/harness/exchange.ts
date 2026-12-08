// The Exchange of the cast (ADR-005 `exchange`): a peer that signs offers under its own key.

import type { VerifiedOffer } from "../../core/verifier.ts";
import { ProtocolVersion } from "../../src/wire.ts";
import type { Agent } from "./agent.ts";
import { Answer } from "./answers.ts";
import { signedWireOffer, strictVerifier, surfacedBy } from "./client.ts";
import type { KeyPair } from "./keys.ts";
import { namedKey } from "./keys.ts";
import type { CastName } from "./peer-material.ts";
import { bind, Peer, type Request, type Responder } from "./peers.ts";
import { keyidResolver } from "./requests.ts";
import { unauthenticated } from "./signed-peer.ts";

/** An offer the Exchange signed, as the wire carries it and as the SDK's verifier surfaces it. */
export interface IssuedOffer {
	offer: Record<string, unknown>;
	verified: VerifiedOffer;
	/** The raw public key that verifies the offer: the key the Exchange signed with. */
	publicKey: Uint8Array<ArrayBuffer>;
}

/** The cast members that are Exchanges. */
export type ExchangeName = "exchange" | "exchange-a" | "exchange-b";

/** An Exchange of the cast. */
export class Exchange extends Peer {
	private constructor(
		bound: Awaited<ReturnType<typeof bind>>,
		readonly keys: KeyPair,
	) {
		super(bound);
	}

	/** Starts the Exchange `name`, signing under `keys(name)`. */
	static async startNamed(name: CastName = "exchange"): Promise<Exchange> {
		return new Exchange(await bind(name), await namedKey(name));
	}

	/** The wire offer `id`, signed under this Exchange's key and naming `exchange` (this
	 * Exchange's own host unless a test needs another value); its `expires_at` is far in the
	 * future. */
	async sign(id = "offer-1", exchange = this.host): Promise<Record<string, unknown>> {
		return signedWireOffer(this.keys.private, id, exchange);
	}

	/** An offer `id` of this Exchange, signed under its key and verified by a strict verifier
	 * that resolves the key. */
	offer(id = "offer-1"): Promise<IssuedOffer> {
		return issue(this.keys, id, this.host);
	}
}

/** The offer `id` of `exchange`, signed under `key` and verified by a strict verifier that
 * resolves the key. */
async function issue(key: KeyPair, id: string, exchange: string): Promise<IssuedOffer> {
	const offer = await signedWireOffer(key.private, id, exchange);
	const verified = await surfacedBy(strictVerifier(key.pub), offer);
	return { offer, verified, publicKey: key.pub };
}

/** An offer `id` of the Exchange at `peer`, signed under the key `keys(<its cast name>)`, as
 * Exchange.offer does for a peer of the cast that is not an Exchange fixture. */
export async function offerFrom(peer: Peer, id = "offer-1"): Promise<IssuedOffer> {
	return issue(await namedKey(peer.name.split(".")[0] ?? ""), id, peer.host);
}

/** The members of a discovery answer from the Exchange at `host`, which each verb's default
 * (not strict) read accepts, with `members` added. */
export function verbMembers(host: string, members: Record<string, unknown> = {}): Record<string, unknown> {
	return { ver: ProtocolVersion, exchange: host, ...members };
}

/** verbMembers, as an answer. */
export function verbAnswer(host: string, members: Record<string, unknown> = {}): Answer {
	return Answer.json(verbMembers(host, members));
}

/** Makes `peer` verify each request with the SDK's server-side verifier, resolving the
 * agent's keyid to its key, and answer a request that verifies with `answer` (a discovery
 * answer by default) and one that does not with the 401 envelope carrying the verdict's
 * reason. Returns the resolver, whose `calls` are the keyids it was asked for. */
export function verifyAgent(peer: Peer, agent: Agent, answer?: Answer | Responder) {
	const resolver = keyidResolver({ [agent.keyId]: agent.keys.pub });
	const ok = answer ?? verbAnswer(peer.host);
	peer.verifyWith(resolver).answer((req: Request) => {
		if (req.verdict?.valid !== true) return Answer.json(unauthenticated(req.verdict?.reason), 401);
		return typeof ok === "function" ? ok(req) : ok;
	});
	return resolver;
}
