// The fixtures and failure checks the client tests share.

import { type ClientOptions, ForaCallError, type UnaryRequest, type UnarySend } from "@fora-protocol/sdk-l1/client";
import { createVerifier, type VerifiedOffer } from "@fora-protocol/sdk-l1/core";
import { signOffer } from "@fora-protocol/sdk-l1/offer-sign";
import { exportRawPublicKey } from "@fora-protocol/sdk-l1/thumbprint";
import { expect } from "vitest";
import { createUnarySend } from "../../client/send.ts";
import { type UnaryCallOptions, unaryCall } from "../../client/transport.ts";
import { agentKeys } from "./keys.ts";
import { withLoopback } from "./ssrf-env.ts";

/** What `p` rejects with, or undefined when it resolves. */
export function rejection(p: Promise<unknown>): Promise<unknown> {
	return p.then(
		() => undefined,
		(e: unknown) => e,
	);
}

/** The ForaCallError `p` rejects with; fails the test when it resolves or rejects with
 * anything else. */
export async function callError(p: Promise<unknown>): Promise<ForaCallError> {
	try {
		await p;
	} catch (e) {
		expect(e).toBeInstanceOf(ForaCallError);
		return e as ForaCallError;
	}
	throw new Error("the call did not fail");
}

/** A PushResources message listing one free resource. */
export function samplePush(): Record<string, unknown> {
	return {
		exchange: "exchange.test",
		tenant_id: "tenant-1",
		entries: [
			{
				domain: "publisher.test",
				path: "/x",
				terms: [
					{
						semantics: "TERM_SEMANTICS_ENUMERATED",
						pricing: { model: "PRICING_MODEL_FREE", rate: "0" },
					},
				],
			},
		],
	};
}

/** A send that records every request it is handed and answers `answer` as JSON. */
export function recordingSend(answer: unknown, status = 200): { send: UnarySend; seen: UnaryRequest[] } {
	const seen: UnaryRequest[] = [];
	const send: UnarySend = async (req) => {
		seen.push(req);
		return { status, body: JSON.stringify(answer) };
	};
	return { send, seen };
}

/** A discover call to the loopback server at `port` through the guarded send, run under
 * withLoopback; `opts` adds a signer or the strict envelope check. */
export function discoverAt(port: number, opts: Pick<UnaryCallOptions, "signer" | "strict"> = {}): Promise<unknown> {
	return withLoopback(() =>
		unaryCall({
			op: "discover",
			target: { baseURL: `http://127.0.0.1:${port}`, service: "fora.v1.ExchangeService", method: "DiscoverResources" },
			message: {},
			send: createUnarySend({ guarded: true }),
			...opts,
		}),
	);
}

/** The JSON body a client sent. */
export function bodyOf(req: UnaryRequest): Record<string, unknown> {
	return JSON.parse(new TextDecoder().decode(req.body)) as Record<string, unknown>;
}

/** The requester the client tests sign for. */
export const REQUESTER = { id: "agent-1", domain: "agent.test", type: "REQUESTER_TYPE_AGENT" };

/** A fresh agent key, and the options under which a client signs with it (keyid agent.v1)
 * as REQUESTER from https://agent.test, over a recordingSend that answers `answer`. */
export async function signingClient(
	answer: unknown = {},
	status = 200,
): Promise<{
	keys: CryptoKeyPair;
	options: Required<Pick<ClientOptions, "requester" | "signer" | "signatureAgent" | "send">>;
	seen: UnaryRequest[];
}> {
	const keys = await agentKeys();
	const { send, seen } = recordingSend(answer, status);
	const options = {
		requester: REQUESTER,
		signer: { privKey: keys.privateKey, keyid: "agent.v1" },
		signatureAgent: "https://agent.test",
		send,
	};
	return { keys, options, seen };
}

/** An offer `id` of `exchange`, signed by a fresh key, and the raw public key that verifies it. */
export async function signedOffer(
	id = "offer-1",
	exchange = "exchange.test",
): Promise<{ offer: Record<string, unknown>; publicKey: Uint8Array<ArrayBuffer> }> {
	const kp = await agentKeys();
	const unsigned: Record<string, unknown> = { offer_id: id, exchange, expires_at: "2099-01-01T00:00:00Z" };
	const signature = await signOffer(unsigned, kp.privateKey);
	return {
		offer: { ...unsigned, signature, signature_algorithm: "EdDSA" },
		publicKey: await exportRawPublicKey(kp.publicKey),
	};
}

/** A strict verifier that resolves every offer's key to `publicKey`, at 2024-01-01. */
export function strictVerifier(publicKey: Uint8Array<ArrayBuffer>) {
	return createVerifier("strict", { resolve: async () => publicKey, now: () => Date.parse("2024-01-01T00:00:00Z") });
}

/** signedOffer's offer, and the same offer as strictVerifier verifies it. */
export async function offerAt(
	id = "offer-1",
	exchange = "exchange.test",
): Promise<{ offer: Record<string, unknown>; verified: VerifiedOffer }> {
	const { offer, publicKey } = await signedOffer(id, exchange);
	const sorted = await strictVerifier(publicKey).sort([offer]);
	const verified = sorted.verified[0];
	if (verified === undefined) throw new Error(`fixture offer ${id} did not verify: ${sorted.rejected[0]?.reason}`);
	return { offer, verified };
}

/** An offer of exchange.test, signed by a fresh key and verified by strictVerifier. */
export async function verifiedOffer(): Promise<VerifiedOffer> {
	return (await offerAt("offer-good", "exchange.test")).verified;
}
