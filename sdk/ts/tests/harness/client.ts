// What a client test builds its client from and drives it with.

import { type CallErrorKind, ForaCallError, type UnaryResponse } from "@fora-protocol/sdk-l1/client";
import { createVerifier, type VerifiedOffer, type Verifier, type VerifierOptions } from "@fora-protocol/sdk-l1/core";
import { OFFER_SIGNATURE_ALGORITHM, signOffer } from "@fora-protocol/sdk-l1/offer-sign";
import { expect } from "vitest";
import { ed25519Identity } from "./keys.ts";
import type { Peer } from "./peers.ts";
import { fixedClock } from "./requests.ts";

/** The Exchange a client is configured for: its host, and its URL. */
export const EXCHANGE_HOST = "exchange.test";
export const EXCHANGE_URL = `https://${EXCHANGE_HOST}`;
/** EXCHANGE_HOST with a path: not a bare host, so an exchange field refuses it. */
export const EXCHANGE_WITH_PATH = `${EXCHANGE_HOST}/path`;
/** The Broker a broker client is configured for. */
export const BROKER_URL = "https://broker.test";
/** An endpoint resolver that sends every offer-derived call to `endpoint`. */
export function endpointAt(endpoint: string): { resolveEndpoint(): Promise<string> } {
	return { resolveEndpoint: async () => endpoint };
}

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

/** The ForaCallError `p` rejects with, checked to be of `kind` and refused before anything
 * reached `peer`: the peer accepted no connection and received no request. A refusal the
 * client made itself carries its token in the cause chain, where refusalReason (`./refusal`)
 * reads it. */
export async function refusedBeforeSending(
	p: Promise<unknown>,
	peer: Peer,
	kind: CallErrorKind,
): Promise<ForaCallError> {
	const err = await callError(p);
	expect(err.kind, err.message).toBe(kind);
	expect(peer.requests).toEqual([]);
	expect(peer.connections, "the peer accepted a connection").toBe(0);
	return err;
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

/** The wire offer `id` of `exchange`, with any further `fields` inside the signature, signed
 * with `privateKey`; its `expires_at` is far in the future. */
export async function signedWireOffer(
	privateKey: CryptoKey,
	id: string,
	exchange: string,
	fields: Record<string, unknown> = {},
): Promise<Record<string, unknown>> {
	const unsigned: Record<string, unknown> = { offer_id: id, exchange, expires_at: "2099-01-01T00:00:00Z", ...fields };
	const signature = await signOffer(unsigned, privateKey);
	return { ...unsigned, signature, signature_algorithm: OFFER_SIGNATURE_ALGORITHM };
}

/** An offer `id` of `exchange`, with any further `fields` inside the signature, signed by a
 * fresh key, and the raw public key that verifies it. */
export async function signedOffer(
	id = "offer-1",
	exchange = EXCHANGE_HOST,
	fields: Record<string, unknown> = {},
): Promise<{ offer: Record<string, unknown>; publicKey: Uint8Array<ArrayBuffer> }> {
	const { keyPair, pub } = await ed25519Identity();
	return { offer: await signedWireOffer(keyPair.privateKey, id, exchange, fields), publicKey: pub };
}

/** A verifier at 2024-01-01 that resolves every offer's key to `key`, or asks `key` for it. */
export function strictVerifier(key: Uint8Array<ArrayBuffer> | undefined | VerifierOptions["resolve"]): Verifier {
	const resolve = typeof key === "function" ? key : async () => key;
	return createVerifier({ resolve, now: fixedClock(Date.parse("2024-01-01T00:00:00Z")) });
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
