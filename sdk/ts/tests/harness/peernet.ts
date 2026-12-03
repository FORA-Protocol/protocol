// The peer harness: a live TLS peer the SDK reaches through its normal guarded path, or the
// same peer in plaintext for a test of a leg that dials http.
//
// The peer suite (tests/**/*.peer.test.ts, run by `vitest run --mode peer`) serves its
// peer through it; the in-process trust tests import only its types and `settle`. That
// suite runs only inside scripts/peer-suites.sh: a container on a Docker network
// of public address space, where /peer-tls holds the run's test CA and a leaf it signed,
// and where the one DNS name the leaf carries resolves through a hosts entry to the
// container's own address, which the SDK's SSRF guard passes. The harness reads the name
// from the leaf, so the name it serves and the name the certificate proves cannot
// disagree. Nothing here relaxes the guard: the peer is served on an address the guard
// checks and passes, and the test CA is trusted only through the SDK's own `ca` parameter.

import { createServer as createPlaintextServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer } from "node:https";

import { describe, expect, it, onTestFinished } from "vitest";

import type { TrustOptions } from "../../resolvers/index.ts";
import { type Answer, causedBy, countConnections, listenOn, writeAnswer } from "./loopback.ts";
import { MANIFEST_HEADERS, manifestJson } from "./origin.ts";
import { guardedPeerAddress, leafName, tlsMaterial } from "./peer-material.ts";

/** What a leg is driven at: the peer in the peer suite, or an in-process target. */
export interface Target {
	/** The target's host name, without a port. */
	name: string;
	/** `https://<name>:<port>`. */
	url: string;
	/** `<name>:<port>`, the authority a bare-host face takes. */
	host: string;
}

/** A live peer, closed when the test that started it ends: a TLS peer unless it was started
 * in plaintext. */
export interface Peer extends Target {
	/** The name the peer is served under: the one DNS name of the run's leaf. */
	name: string;
	/** `https://<name>:<port>`, or `http://<name>:<port>` for a peer served in plaintext. */
	url: string;
	/** The run's test CA, as one PEM certificate: the value of an SDK `ca` parameter. */
	ca: string;
	/** The path of every request the peer received, without its query, in order. */
	paths(): readonly string[];
	/** Every request the peer received, in order: its method, URL and header fields. */
	requests(): readonly PeerRequest[];
	/** How many TCP connections the peer accepted. A dial the guard refused makes none, so
	 * a connection with no request is a dial that reached the peer and stopped before a
	 * request: a TLS handshake the client refused. */
	connections(): number;
}

/** A request a peer received, recorded before its listener saw it. */
export interface PeerRequest {
	method: string;
	/** The URL the request names: the peer's scheme, the Host the client sent and the
	 * request target as it arrived, its query included. */
	url: string;
	/** Every header field line the client sent, in order. */
	headers: Headers;
}

/** How a peer is served. */
export interface PeerOptions {
	/** Serve plain http instead of TLS, under the same name and address, recording the same
	 * way. */
	plaintext?: boolean;
}

/** The path of `req`, without its query. */
function pathOf(req: IncomingMessage): string {
	return (req.url ?? "").split("?")[0] ?? "";
}

/** `req` as a peer at `scheme`://`host` records it: its header lines copied as sent. */
function requestOf(req: IncomingMessage, scheme: string, host: string): PeerRequest {
	const headers = new Headers();
	for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
		headers.append(req.rawHeaders[i] ?? "", req.rawHeaders[i + 1] ?? "");
	}
	return { method: req.method ?? "", url: `${scheme}://${req.headers.host ?? host}${req.url ?? ""}`, headers };
}

/**
 * servePeer serves `listener` over TLS, with the run's leaf, on a free port of the address
 * the leaf's name resolves to, recording each request (its path, and its method, URL and
 * headers) before `listener` sees it, and hands `listener` the peer itself, so an answer
 * can name the peer's own URL. With
 * `plaintext` set it serves plain http instead, on the same address. The listener is
 * attached once the peer listens and its URL is known: no request can arrive before then,
 * since no client knows the port. It must be called inside a test: the peer closes when that
 * test ends.
 */
export async function servePeer(
	listener: (req: IncomingMessage, res: ServerResponse, peer: Peer) => void,
	opts: PeerOptions = {},
): Promise<Peer> {
	const tls = tlsMaterial();
	const name = leafName(tls.cert);
	const address = await guardedPeerAddress(name);
	const paths: string[] = [];
	const requests: PeerRequest[] = [];
	const server = opts.plaintext === true ? createPlaintextServer() : createServer({ cert: tls.cert, key: tls.key });
	const connections = countConnections(server);
	const listening = await listenOn(server, address);
	onTestFinished(listening.stop);
	const host = `${name}:${new URL(listening.url).port}`;
	const scheme = opts.plaintext === true ? "http" : "https";
	const url = `${scheme}://${host}`;
	const peer: Peer = { name, url, host, ca: tls.ca, paths: () => paths, requests: () => requests, connections };
	server.on("request", (req: IncomingMessage, res: ServerResponse) => {
		paths.push(pathOf(req));
		requests.push(requestOf(req, scheme, host));
		listener(req, res, peer);
	});
	return peer;
}

/** What a peer answers each request with, given the request's path and the peer itself. */
export type PeerAnswerer = (path: string, peer: Peer) => Answer | Promise<Answer>;

/**
 * startPeer serves `answer` as servePeer does, with `opts`, writing what it returns for each
 * request's path. It must be called inside a test: the peer closes when that test ends.
 */
export async function startPeer(answer: PeerAnswerer, opts: PeerOptions = {}): Promise<Peer> {
	return servePeer((req, res, peer) => {
		// Drain the request body before answering, so a POST's bytes never reset the socket.
		req.resume();
		req.on("end", () => {
			void Promise.resolve(answer(pathOf(req), peer)).then(
				(reply) => writeAnswer(res, reply),
				(err: unknown) => writeAnswer(res, { status: 500, body: String(err) }),
			);
		});
	}, opts);
}

/** The verification code Node reports when the peer's certificate does not chain to a
 * trusted root: the peer serves its leaf alone, so a client that does not trust the run's
 * CA cannot verify the first certificate. */
const UNTRUSTED_CHAIN = "UNABLE_TO_VERIFY_LEAF_SIGNATURE";

/** The message Node gives that code, for a leg that keeps only a cause's message. */
const UNTRUSTED_CHAIN_MESSAGE = "unable to verify the first certificate";

/** Reports whether `err`, or any error in its cause chain, is a refusal of the peer's
 * certificate chain: the TLS verification failed, not the dial or the request. */
export function untrustedChain(err: unknown): boolean {
	const refused = (e: Error) =>
		(e as { code?: unknown }).code === UNTRUSTED_CHAIN || e.message.includes(UNTRUSTED_CHAIN_MESSAGE);
	return causedBy(err, refused) !== undefined;
}

/** The answer of an Exchange whose manifest names the peer itself as its endpoint. */
export function manifestAnswer(peer: Peer): Answer {
	return { status: 200, body: manifestJson(peer.url), headers: MANIFEST_HEADERS };
}

/** One leg the SDK builds, as the private-CA cases (describeTrustLegs) and the in-process
 * trust cases drive it. Every such leg is listed once, in trust-legs.ts. */
export interface Leg {
	/** The leg, as the test names it. */
	name: string;
	/** The path of a request the leg sends to the peer. */
	path: string;
	/** What the peer answers the request for each path with. */
	answer(peer: Peer, path: string): Answer | Promise<Answer>;
	/** Drives the leg at `target` through the public API, with `trust` as its trust
	 * parameter. The peer suite drives it at the peer; the in-process cases drive it at a
	 * loopback origin. */
	drive(target: Target, trust: TrustOptions): Promise<unknown>;
	/** Set for a leg that answers a failed read with undefined instead of an error: its
	 * refusal is observed at the peer alone. */
	soft?: true;
	/** Set for a leg the SDK builds without the SSRF guard, by design: the client's home
	 * send, to the base URL the caller configured, and the key resolver for a fixed,
	 * operator-chosen URL. Such a leg dials a loopback target, so the in-process case that
	 * checks the guard still refuses one observes the dial instead. */
	unguarded?: true;
	/** Checks what the leg returned once it reached the peer: these peers serve real
	 * answers, so the leg's value is checked on top of the verdict. */
	accepted(value: unknown, peer: Peer): void;
}

/** What a leg's run came to: its value, or the error it threw. */
export type Settled = { ok: true; value: unknown } | { ok: false; error: unknown };

/** Runs `run` and reports what it came to, whether it threw before it returned a promise
 * or the promise rejected. */
export async function settle(run: () => Promise<unknown>): Promise<Settled> {
	try {
		return { ok: true, value: await run() };
	} catch (error) {
		return { ok: false, error };
	}
}

/** A peer that answers each request with what `leg` answers for its path. */
function peerFor(leg: Leg): Promise<Peer> {
	return startPeer((path, peer) => leg.answer(peer, path));
}

/**
 * describeTrustLegs writes the private-CA cases for each leg: without the trust
 * parameter, the leg's TLS check refuses the test CA, so a dial reaches the peer and no
 * request does; with it set to the test CA, as one certificate and as a list, the peer
 * receives a request for the leg's path, at any point in the sequence. Then the leg must
 * have returned, and `accepted` checks what it returned.
 */
export function describeTrustLegs(legs: readonly Leg[]): void {
	for (const leg of legs) {
		describe(leg.name, () => {
			it("refuses the test-CA peer without the trust parameter", async () => {
				const peer = await peerFor(leg);
				const outcome = await settle(() => leg.drive(peer, {}));
				expect(peer.connections(), "the leg never dialled the peer").toBeGreaterThan(0);
				expect(peer.paths(), "a request reached the peer over an untrusted chain").toEqual([]);
				if (leg.soft === true) {
					expect(outcome).toEqual({ ok: true, value: undefined });
				} else {
					expect(outcome.ok, "the leg succeeded over an untrusted chain").toBe(false);
					if (!outcome.ok) expect(untrustedChain(outcome.error), String(outcome.error)).toBe(true);
				}
			});

			// `ca` takes one PEM certificate or a list of them; each form names the test CA.
			for (const [form, ca] of [
				["one certificate", (peer: Peer) => peer.ca],
				["a list of certificates", (peer: Peer) => [peer.ca]],
			] as const) {
				it(`reaches the test-CA peer with the trust parameter set to the test CA, as ${form}`, async () => {
					const peer = await peerFor(leg);
					const outcome = await settle(() => leg.drive(peer, { ca: ca(peer) }));
					const why = outcome.ok ? "the leg returned" : `the leg threw ${String(outcome.error)}`;
					expect(peer.paths(), `no request for ${leg.path} reached the peer (${why})`).toContain(leg.path);
					if (!outcome.ok) throw outcome.error;
					leg.accepted(outcome.value, peer);
				});
			}
		});
	}
}
