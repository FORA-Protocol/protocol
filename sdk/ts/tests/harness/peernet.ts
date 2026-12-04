// The peer harness: a live TLS peer the SDK reaches through its normal guarded path, or the
// same peer in plaintext for a test of a leg that dials http.
//
// The peer suite (tests/**/*.peer.test.ts, run by `vitest run --mode peer`) serves its
// peer through it. The leg it drives, the leg's target and what the peer answers are
// trust-legs.ts's, which imports no peer harness, so the in-process trust tests load none
// of it. That suite runs only inside scripts/peer-suites.sh: a container on a Docker
// network of public address space, where /peer-tls holds the run's test CA and a leaf it
// signed, and where the one DNS name the leaf carries resolves through a hosts entry to
// the container's own address, which the SDK's SSRF guard passes. The harness reads the
// name from the leaf, so the name it serves and the name the certificate proves cannot
// disagree. Nothing here relaxes the guard: the peer is served on an address the guard
// checks and passes, and the test CA is trusted only through the SDK's own `ca` parameter.

import { createServer as createPlaintextServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer } from "node:https";

import type { ForaCallError } from "@fora-protocol/sdk-l1/client";
import { describe, expect, it, onTestFinished } from "vitest";

import { callError, causedBy, deliveryAt, settle } from "./client.ts";
import { type Answer, countConnections, listenOn, requestPath, writeAnswer } from "./loopback.ts";
import { guardedPeerAddress, leafName, tlsMaterial } from "./peer-material.ts";
import type { Leg, Target } from "./trust-legs.ts";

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
	/** Every request the peer received, in order: its method, request target and header
	 * fields. */
	requests(): readonly PeerRequest[];
	/** The one request the peer received. It fails the test unless exactly one arrived. */
	received(): PeerRequest;
	/** How many TCP connections the peer accepted. A dial the guard refused makes none, so
	 * a connection with no request is a dial that reached the peer and stopped before a
	 * request: a TLS handshake the client refused. */
	connections(): number;
}

/** A request a peer received, recorded before its listener saw it. */
export interface PeerRequest {
	method: string;
	/** The request target as the peer received it: the path and the query. A test that
	 * needs the absolute URL builds it from the peer's `url`. */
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

/** `req` as a peer records it: its header lines copied as sent. */
function requestOf(req: IncomingMessage): PeerRequest {
	const headers = new Headers();
	for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
		headers.append(req.rawHeaders[i] ?? "", req.rawHeaders[i + 1] ?? "");
	}
	return { method: req.method ?? "", url: req.url ?? "", headers };
}

/**
 * servePeer serves `listener` over TLS, with the run's leaf, on a free port of the address
 * the leaf's name resolves to, recording each request (its method, request target and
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
	const requests: PeerRequest[] = [];
	const paths = () => requests.map(requestPath);
	const received = () => {
		const [only, ...more] = requests;
		if (only === undefined || more.length > 0) {
			throw new Error(`peernet: the peer received ${JSON.stringify(paths())}, want exactly one request`);
		}
		return only;
	};
	const server = opts.plaintext === true ? createPlaintextServer() : createServer({ cert: tls.cert, key: tls.key });
	const connections = countConnections(server);
	const listening = await listenOn(server, address);
	onTestFinished(listening.stop);
	const host = `${name}:${listening.port}`;
	const scheme = opts.plaintext === true ? "http" : "https";
	const url = `${scheme}://${host}`;
	const peer: Peer = { name, url, host, ca: tls.ca, paths, requests: () => requests, received, connections };
	server.on("request", (req: IncomingMessage, res: ServerResponse) => {
		requests.push(requestOf(req));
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
			void Promise.resolve(answer(requestPath(req), peer)).then(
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

/** The ForaCallError a delivery fetch of `path` ends in, from a live edge (startPeer) that
 * answers with `answer`, reached through the fetch's own guarded dispatcher and trusting the
 * run's test CA. It fails the test unless the edge received exactly that request, since a
 * failure before the edge would be a failure for another reason. */
export async function fetchFails(answer: PeerAnswerer, path = "/doc"): Promise<ForaCallError> {
	const edge = await startPeer(answer);
	const err = await callError(deliveryAt(`${edge.url}${path}`, {}, { ca: edge.ca }));
	expect(edge.paths(), "the fetch never reached the edge").toEqual([path]);
	return err;
}
