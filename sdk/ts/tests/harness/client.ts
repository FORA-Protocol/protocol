// The agent the SDK tests sign as, and the fixtures and failure checks the client tests share.

import {
	type ClientOptions,
	ForaCallError,
	type UnaryRequest,
	type UnaryResponse,
	type UnarySend,
} from "@fora-protocol/sdk-l1/client";
import { createVerifier, type VerifiedOffer } from "@fora-protocol/sdk-l1/core";
import { OFFER_SIGNATURE_ALGORITHM, signOffer } from "@fora-protocol/sdk-l1/offer-sign";
import { expect } from "vitest";
import { type Content, type ContentFetchOptions, fetchContent } from "../../client/content.ts";
import { createUnarySend } from "../../client/send.ts";
import { type UnaryCallOptions, unaryCall } from "../../client/transport.ts";
import { type Ed25519Identity, ed25519Identity } from "./keys.ts";
import { type SsrfFlag, withLoopback } from "./ssrf-env.ts";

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

/** The ForaCallError `run` throws; fails the test, under `label` when given, when it
 * returns or throws anything else. */
export function thrownCallError(run: () => unknown, label?: string): ForaCallError {
	try {
		run();
	} catch (e) {
		expect(e, label).toBeInstanceOf(ForaCallError);
		return e as ForaCallError;
	}
	throw new Error(`${label ?? "the call"} did not fail`);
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

/** A send's answer carrying `answer` as JSON, with `status`. */
export function jsonAnswer(answer: unknown, status = 200): UnaryResponse {
	return { status, body: JSON.stringify(answer) };
}

/** A send that records every request it is handed and answers `answer` as JSON. */
export function recordingSend(answer: unknown, status = 200): { send: UnarySend; seen: UnaryRequest[] } {
	const seen: UnaryRequest[] = [];
	const send: UnarySend = async (req) => {
		seen.push(req);
		return jsonAnswer(answer, status);
	};
	return { send, seen };
}

/** A discover call to the loopback server at `base` through the guarded send, run under
 * withLoopback; `opts` adds a signer or the strict envelope check. */
export function discoverAt(base: string, opts: Pick<UnaryCallOptions, "signer" | "strict"> = {}): Promise<unknown> {
	return withLoopback(() =>
		unaryCall({
			op: "discover",
			target: { baseURL: base, service: "fora.v1.ExchangeService", method: "DiscoverResources" },
			message: {},
			send: createUnarySend({ guarded: true }),
			...opts,
		}),
	);
}

/** A delivery fetch of `url` as a fresh agentSigner, run under withLoopback with `flags`, both
 * by default; `opts` adds a dispatcher, a timeout or a byte cap. */
export async function deliveryAt(
	url: string,
	opts: Pick<ContentFetchOptions, "dispatcher" | "timeoutMs" | "maxBytes"> = {},
	flags?: readonly SsrfFlag[],
): Promise<Content> {
	const agent = await agentSigner();
	return withLoopback(() => fetchContent(url, { ...agent, ...opts }), flags);
}

/** The JSON body a client sent. */
export function bodyOf(req: UnaryRequest): Record<string, unknown> {
	return JSON.parse(new TextDecoder().decode(req.body)) as Record<string, unknown>;
}

/** The Exchange a client is configured for. */
export const EXCHANGE_URL = "https://exchange.test";

/** The agent the tests sign as: the keyid it names and the directory that publishes its key. */
export const AGENT: Readonly<{ keyid: string; directory: string }> = {
	keyid: "agent.v1",
	directory: "https://agent.test",
};

/** The requester the client tests sign for: the agent, named by its directory's host. */
export const REQUESTER = {
	id: "agent-1",
	domain: new URL(AGENT.directory).host,
	type: "REQUESTER_TYPE_AGENT",
} as const;

/** A fresh key signing as AGENT: the identity, and the signer options a signing transport
 * takes. */
export interface AgentSigner extends Ed25519Identity {
	privKey: CryptoKey;
	keyid: string;
	signatureAgent: string;
}

/** A fresh AgentSigner. */
export async function agentSigner(): Promise<AgentSigner> {
	const id = await ed25519Identity();
	return { ...id, privKey: id.keyPair.privateKey, keyid: AGENT.keyid, signatureAgent: AGENT.directory };
}

/** The client options that sign as `agent` and present its public half on a bound fetch. */
export function agentOptions(
	agent: AgentSigner,
): Required<Pick<ClientOptions, "signer" | "signatureAgent" | "agentPublicKey">> {
	return {
		signer: { privKey: agent.privKey, keyid: agent.keyid },
		signatureAgent: agent.signatureAgent,
		agentPublicKey: agent.keyPair.publicKey,
	};
}

/** A fresh agentSigner, and the options under which a client signs as it for REQUESTER
 * over a recordingSend that answers `answer`. */
export async function signingClient(
	answer: unknown = {},
	status = 200,
): Promise<{
	agent: AgentSigner;
	options: Required<Pick<ClientOptions, "requester" | "signer" | "signatureAgent" | "agentPublicKey" | "send">>;
	seen: UnaryRequest[];
}> {
	const agent = await agentSigner();
	const { send, seen } = recordingSend(answer, status);
	return { agent, options: { requester: REQUESTER, ...agentOptions(agent), send }, seen };
}

/** An offer `id` of `exchange`, signed by a fresh key, and the raw public key that verifies it. */
export async function signedOffer(
	id = "offer-1",
	exchange = "exchange.test",
): Promise<{ offer: Record<string, unknown>; publicKey: Uint8Array<ArrayBuffer> }> {
	const { keyPair, pub } = await ed25519Identity();
	const unsigned: Record<string, unknown> = { offer_id: id, exchange, expires_at: "2099-01-01T00:00:00Z" };
	const signature = await signOffer(unsigned, keyPair.privateKey);
	return { offer: { ...unsigned, signature, signature_algorithm: OFFER_SIGNATURE_ALGORITHM }, publicKey: pub };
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
