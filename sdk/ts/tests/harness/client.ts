// What a client test builds its client from and drives it with.

import {
	type Client,
	type ClientOptions,
	createClient,
	ForaCallError,
	type UnaryRequest,
	type UnaryResponse,
	type UnarySend,
} from "@fora-protocol/sdk-l1/client";
import { createVerifier, type VerifiedOffer, type Verifier, type VerifierOptions } from "@fora-protocol/sdk-l1/core";
import { OFFER_SIGNATURE_ALGORITHM, signOffer } from "@fora-protocol/sdk-l1/offer-sign";
import { expect } from "vitest";
import { type Content, type ContentFetchOptions, createContentFetch, fetchContent } from "../../client/content.ts";
import { createUnarySend } from "../../client/send.ts";
import { type UnaryCallOptions, unaryCall } from "../../client/transport.ts";
import type { TrustOptions } from "../../resolvers/index.ts";
import { refusalReason } from "../../src/refusal.ts";
import { ProtocolVersion } from "../../src/wire.ts";
import { type Ed25519Identity, ed25519Identity } from "./keys.ts";
import { fixedClock } from "./requests.ts";

/** The Exchange a client is configured for: its host, and its URL. */
export const EXCHANGE_HOST = "exchange.test";
export const EXCHANGE_URL = `https://${EXCHANGE_HOST}`;
/** EXCHANGE_HOST with a path: not a bare host, so an exchange field refuses it. */
export const EXCHANGE_WITH_PATH = `${EXCHANGE_HOST}/path`;
/** The Exchange a client is configured for when its verb routes by the request's own
 * exchange, so that the request does not go to it. */
export const HOME_URL = "https://home.test";
/** The Exchange's admin endpoint an AdminClient is configured for. */
export const ADMIN_URL = `https://admin.${EXCHANGE_HOST}`;
/** The Broker a broker client is configured for. */
export const BROKER_URL = "https://broker.test";
/** Two other Exchanges, for a request that a broker splits across Exchanges. */
export const EXCHANGE_A = "exchange-a.test";
export const EXCHANGE_B = "exchange-b.test";

/** A class a caught failure is checked against. */
type ErrorClass<E> = abstract new (...args: never[]) => E;

/** `err`, checked to be a `cls` under `label`; fails the test when it is not. */
function checked<E>(err: unknown, cls: ErrorClass<E>, label?: string): E {
	expect(err, label).toBeInstanceOf(cls);
	return err as E;
}

/** What a call came to: the value it returned, or the error it threw or rejected with. */
export type Settled<T = unknown> = { ok: true; value: T } | { ok: false; error: unknown };

/** What `run` came to when it ran: its value, or what it threw. */
function ran<T>(run: () => T): Settled<T> {
	try {
		return { ok: true, value: run() };
	} catch (error) {
		return { ok: false, error };
	}
}

/** What `p` came to: its value, or what it rejected with. */
function resolved<T>(p: Promise<T>): Promise<Settled<T>> {
	return p.then(
		(value): Settled<T> => ({ ok: true, value }),
		(error: unknown): Settled<T> => ({ ok: false, error }),
	);
}

/** The error a call came to, or undefined when it returned. */
const errorOf = (outcome: Settled<unknown>): unknown => (outcome.ok ? undefined : outcome.error);

/** What `run` came to, whether it threw before it returned a promise or the promise
 * rejected: a call that may refuse its arguments synchronously, as a Node reader refuses
 * a `ca` that names no certificate, is observed the same way as one that rejects. */
export async function settle<T>(run: () => Promise<T>): Promise<Settled<T>> {
	const started = ran(run);
	return started.ok ? resolved(started.value) : started;
}

/** What `p` rejects with, or undefined when it resolves. With `cls`, the rejection checked
 * to be a `cls`: the test fails, under `label` when given, when `p` resolves or rejects
 * with anything else. */
export function rejection(p: Promise<unknown>): Promise<unknown>;
export function rejection<E>(p: Promise<unknown>, cls: ErrorClass<E>, label?: string): Promise<E>;
export async function rejection<E>(p: Promise<unknown>, cls?: ErrorClass<E>, label?: string): Promise<unknown> {
	const err = errorOf(await resolved(p));
	return cls === undefined ? err : checked(err, cls, label);
}

/** What `run` throws, or undefined when it returns. With `cls`, the throw checked to be a
 * `cls`: the test fails, under `label` when given, when `run` returns or throws anything
 * else. */
export function thrown(run: () => unknown): unknown;
export function thrown<E>(run: () => unknown, cls: ErrorClass<E>, label?: string): E;
export function thrown<E>(run: () => unknown, cls?: ErrorClass<E>, label?: string): unknown {
	const err = errorOf(ran(run));
	return cls === undefined ? err : checked(err, cls, label);
}

/** The first error in `err`'s cause chain, `err` included, that `match` accepts, or
 * undefined. The chain follows `cause` while it holds an Error, and stops at a link it has
 * seen, so a cycle ends it. */
export function causedBy(err: unknown, match: (e: Error) => boolean): Error | undefined {
	const seen = new Set<Error>();
	for (let e: unknown = err; e instanceof Error && !seen.has(e); e = e.cause) {
		if (match(e)) return e;
		seen.add(e);
	}
	return undefined;
}

/** Report whether `err` is the address check's refusal, by the token in its cause chain:
 * every leg keeps it, the delivery leg too, which redacts the rest of its cause. */
export function refusedByGuard(err: unknown): boolean {
	return refusalReason(err) === "address_refused";
}

/** The ForaCallError `p` rejects with; fails the test when it resolves or rejects with
 * anything else. */
export function callError(p: Promise<unknown>): Promise<ForaCallError> {
	return rejection(p, ForaCallError);
}

/** The ForaCallError `run` throws; fails the test, under `label` when given, when it
 * returns or throws anything else. */
export function thrownCallError(run: () => unknown, label?: string): ForaCallError {
	return thrown(run, ForaCallError, label);
}

/** A value no message carries by accident, so its absence from a message is evidence. */
export const PROBE = "probe-6c1f0e";

/** Fails when a carried value appears in the error's message: the values are the peer's,
 * so a log line must never repeat them. */
export function expectNotRendered(err: ForaCallError): void {
	for (const [name, value] of err.headers) {
		expect(err.message, `the message renders ${name}`).not.toContain(value);
	}
}

/** A coding the client did not negotiate is refused as malformed, and says so. */
export function expectCodingRefused(failure: unknown): void {
	expect(failure).toBeInstanceOf(ForaCallError);
	expect((failure as ForaCallError).kind).toBe("malformed");
	expect(String((failure as ForaCallError).cause ?? "")).toContain("content-encoding");
}

/** The ForaCallError a discover of EXCHANGE_HOST ends in, on a client of EXCHANGE_URL that
 * sends as REQUESTER and whose every call is answered with `answer` as JSON with `status`;
 * `options` add to or replace the client's. */
export function discoverFails(answer: unknown, status = 200, options: ClientOptions = {}): Promise<ForaCallError> {
	return callError(recordingClient(answer, status, options).client.discover({ exchange: EXCHANGE_HOST }));
}

/** A discovery answer from EXCHANGE_HOST, which each verb's default (not strict) read accepts. */
export const VERB_ANSWER = { ver: ProtocolVersion, exchange: EXCHANGE_HOST } as const;

/** A terms digest of the form an Exchange publishes. */
export const TERMS_DIGEST = `sha256:${"ab".repeat(32)}`;

/** A PushResources message listing one free resource. */
export function samplePush(): Record<string, unknown> {
	return {
		exchange: EXCHANGE_HOST,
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

/** A discover call to `base` through the configured leg's default send, which is not
 * guarded: the home Exchange is the operator's own address, so the send dials `base` as
 * given, a loopback listener over plaintext included. `opts` adds a signer, the strict
 * envelope check or the guarded leg's scheme gate, which runs above the send. */
export function discoverAt(
	base: string,
	opts: Pick<UnaryCallOptions, "signer" | "strict" | "guarded"> = {},
): Promise<unknown> {
	return unaryCall({
		op: "discover",
		target: { baseURL: base, service: "fora.v1.ExchangeService", method: "DiscoverResources" },
		message: {},
		send: createUnarySend({ guarded: false }),
		...opts,
	});
}

/** A delivery fetch of `url` as a fresh agentSigner: the shared fetchContent, or, with
 * `trust`, one built for it (a peer test passes the peer's `ca`). It dials through the
 * fetch's own guarded dispatcher unless `opts` supplies one; `opts` also adds a timeout or
 * a byte cap. */
export async function deliveryAt(
	url: string,
	opts: Pick<ContentFetchOptions, "dispatcher" | "timeoutMs" | "maxBytes"> = {},
	trust?: TrustOptions,
): Promise<Content> {
	const agent = await agentSigner();
	const fetch = trust === undefined ? fetchContent : createContentFetch(trust);
	return fetch(url, { ...agent, ...opts });
}

/** The JSON body a client sent. */
export function bodyOf(req: UnaryRequest): Record<string, unknown> {
	return JSON.parse(new TextDecoder().decode(req.body)) as Record<string, unknown>;
}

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

/** The client options that sign as `agent`, an AgentSigner or any key pair with its keyid and
 * directory, and present its public half on a bound fetch. */
export function agentOptions(
	agent: Pick<AgentSigner, "keyPair" | "keyid" | "signatureAgent">,
): Required<Pick<ClientOptions, "signer" | "signatureAgent" | "agentPublicKey">> {
	return {
		signer: { privKey: agent.keyPair.privateKey, keyid: agent.keyid },
		signatureAgent: agent.signatureAgent,
		agentPublicKey: agent.keyPair.publicKey,
	};
}

/** A client of EXCHANGE_URL signing as a fresh agentSigner, over the SDK's own sends, with
 * `opts` on top (a peer test passes the peer's `ca`); and the agent, the key its proofs of
 * possession are minted under. */
export async function agentClient(opts: ClientOptions = {}): Promise<{ client: Client; agent: AgentSigner }> {
	const agent = await agentSigner();
	return { client: createClient(EXCHANGE_URL, { ...agentOptions(agent), ...opts }), agent };
}

/** One of the SDK's client factories: createClient, createBrokerClient, createCatalogClient
 * or createAdminClient. */
export type ClientFace<C> = (baseURL: string, options: ClientOptions) => C;

/** The client `face` builds for `base`, sending as REQUESTER over recordingSends answering
 * `answer` as JSON with `status`, the options it is built from, and what it sent: `seen` on the
 * configured leg and `routed` on the offer-derived (guarded) one; `options` add to or replace
 * the client's. */
export function recordingFace<C, O extends ClientOptions = Record<never, never>>(
	face: ClientFace<C>,
	base: string,
	answer: unknown = {},
	status = 200,
	options: O = {} as O,
) {
	const home = recordingSend(answer, status);
	const routed = recordingSend(answer, status);
	const all = { requester: REQUESTER, send: home.send, guardedSend: routed.send, ...options };
	return { client: face(base, all), options: all, seen: home.seen, routed: routed.seen };
}

/** `face`, building its client without the requester recordingFace gives it. */
export function withoutRequester<C>(face: ClientFace<C>): ClientFace<C> {
	return (base, { requester: _requester, ...options }) => face(base, options);
}

/** recordingFace's Exchange client, of `base`. */
export function recordingClient<O extends ClientOptions = Record<never, never>>(
	answer: unknown = {},
	status = 200,
	options: O = {} as O,
	base = EXCHANGE_URL,
) {
	return recordingFace(createClient, base, answer, status, options);
}

/** recordingFace, signing as a fresh agentSigner; `options` add to or replace the client's. */
export async function signingFace<C, O extends ClientOptions = Record<never, never>>(
	face: ClientFace<C>,
	base: string,
	answer: unknown = {},
	status = 200,
	options: O = {} as O,
) {
	const agent = await agentSigner();
	return { agent, ...recordingFace(face, base, answer, status, { ...agentOptions(agent), ...options }) };
}

/** signingFace's Exchange client, of EXCHANGE_URL. */
export function signingClient<O extends ClientOptions = Record<never, never>>(
	answer: unknown = {},
	status = 200,
	options: O = {} as O,
) {
	return signingFace(createClient, EXCHANGE_URL, answer, status, options);
}

/** An offer `id` of `exchange`, with any further `fields` inside the signature, signed by a
 * fresh key, and the raw public key that verifies it. */
export async function signedOffer(
	id = "offer-1",
	exchange = EXCHANGE_HOST,
	fields: Record<string, unknown> = {},
): Promise<{ offer: Record<string, unknown>; publicKey: Uint8Array<ArrayBuffer> }> {
	const { keyPair, pub } = await ed25519Identity();
	const unsigned: Record<string, unknown> = { offer_id: id, exchange, expires_at: "2099-01-01T00:00:00Z", ...fields };
	const signature = await signOffer(unsigned, keyPair.privateKey);
	return { offer: { ...unsigned, signature, signature_algorithm: OFFER_SIGNATURE_ALGORITHM }, publicKey: pub };
}

/** A strict verifier at 2024-01-01 that resolves every offer's key to `key`, or asks `key`
 * for it. */
export function strictVerifier(key: Uint8Array<ArrayBuffer> | undefined | VerifierOptions["resolve"]): Verifier {
	const resolve = typeof key === "function" ? key : async () => key;
	return createVerifier("strict", { resolve, now: fixedClock(Date.parse("2024-01-01T00:00:00Z")) });
}

/** The VerifiedOffer `verifier` surfaces for `offer`; throws when it rejects it. */
export async function surfacedBy(verifier: Verifier, offer: Record<string, unknown>): Promise<VerifiedOffer> {
	const sorted = await verifier.sort([offer]);
	const verified = sorted.verified[0];
	if (verified === undefined) {
		throw new Error(`fixture offer ${String(offer.offer_id)} did not verify: ${sorted.rejected[0]?.reason}`);
	}
	return verified;
}

/** A verifier with verification off: it surfaces every offer it is handed, whatever it
 * carries. */
export function offVerifier(): Verifier {
	return createVerifier("off", { resolve: async () => undefined, now: fixedClock(0) });
}

/** `offer` as verification off surfaces it, whatever it carries. */
export function unverifiedOffer(offer: Record<string, unknown>): Promise<VerifiedOffer> {
	return surfacedBy(offVerifier(), offer);
}

/** signedOffer's offer, and the same offer as strictVerifier verifies it. */
export async function offerAt(
	id = "offer-1",
	exchange = EXCHANGE_HOST,
): Promise<{ offer: Record<string, unknown>; verified: VerifiedOffer }> {
	const { offer, publicKey } = await signedOffer(id, exchange);
	return { offer, verified: await surfacedBy(strictVerifier(publicKey), offer) };
}

/** An offer of EXCHANGE_HOST, signed by a fresh key and verified by strictVerifier. */
export async function verifiedOffer(): Promise<VerifiedOffer> {
	return (await offerAt("offer-good", EXCHANGE_HOST)).verified;
}
