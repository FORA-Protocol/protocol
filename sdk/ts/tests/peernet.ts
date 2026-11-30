// The peer harness: a live TLS peer the SDK reaches through its normal guarded path.
//
// Only the peer suite imports it (tests/**/*.peer.test.ts, run by `vitest run --mode peer`),
// and that suite runs only inside scripts/peer-suites.sh: a container on a Docker network
// of public address space, where /peer-tls holds the run's test CA and a leaf it signed,
// and where the one DNS name the leaf carries resolves through a hosts entry to the
// container's own address, which the SDK's SSRF guard passes. The harness reads the name
// from the leaf, so the name it serves and the name the certificate proves cannot
// disagree. Nothing here relaxes the guard: the peer is served on an address the guard
// checks and passes, and the test CA is trusted only through the SDK's own `ca` parameter.

import type { RequestListener } from "node:http";
import { createServer } from "node:https";

import { describe, expect, it, onTestFinished } from "vitest";

import { type Content, type ContentFetchOptions, createContentFetch } from "../client/content.ts";
import { type Client, type ClientOptions, createClient } from "../client/index.ts";
import type { TrustOptions } from "../resolvers/index.ts";
import { agentKeys } from "./agent-keys.ts";
import { acceptedConnections, listenLoopback } from "./loopback-harness.ts";
import { guardedPeerAddress, leafName, tlsMaterial } from "./peer-material.ts";
import { causedBy, manifestJson } from "./resolvers-harness.ts";

/** What the peer answers a request with. */
export interface PeerAnswer {
	status: number;
	body: string;
	headers?: Record<string, string>;
}

/** The content type of a JSON answer. */
export const JSON_TYPE = { "content-type": "application/json" };

/** What a leg is driven at: the peer in the peer suite, or an in-process target. */
export interface Target {
	/** The target's host name, without a port. */
	name: string;
	/** `https://<name>:<port>`. */
	url: string;
	/** `<name>:<port>`, the authority a bare-host face takes. */
	host: string;
}

/** A live TLS peer, closed when the test that started it ends. */
export interface Peer extends Target {
	/** The name the peer is served under: the one DNS name of the run's leaf. */
	name: string;
	/** The run's test CA, as one PEM certificate: the value of an SDK `ca` parameter. */
	ca: string;
	/** The path of every request the peer received, without its query, in order. */
	paths(): readonly string[];
	/** How many TCP connections the peer accepted. A dial the guard refused makes none, so
	 * a connection with no request is a dial that reached the peer and stopped before a
	 * request: a TLS handshake the client refused. */
	connections(): number;
}

/**
 * servePeer serves `listener` over TLS, with the run's leaf, on a free port of the address
 * the leaf's name resolves to, recording each request's path before `listener` sees it. It
 * must be called inside a test: the peer closes when that test ends.
 */
export async function servePeer(listener: RequestListener): Promise<Peer> {
	const tls = tlsMaterial();
	const name = leafName(tls.cert);
	const address = await guardedPeerAddress(name);
	const paths: string[] = [];
	const server = createServer({ cert: tls.cert, key: tls.key }, (req, res) => {
		paths.push((req.url ?? "").split("?")[0] ?? "");
		listener(req, res);
	});
	const accepted = acceptedConnections(server);
	const port = await listenLoopback(server, address);
	onTestFinished(
		() =>
			new Promise<void>((resolve) => {
				server.closeAllConnections();
				server.close(() => resolve());
			}),
	);
	const host = `${name}:${port}`;
	return {
		name,
		url: `https://${host}`,
		host,
		ca: tls.ca,
		paths: () => paths,
		connections: () => accepted.length,
	};
}

/**
 * startPeer serves `answer`, given each request's path, as servePeer does. It must be
 * called inside a test: the peer closes when that test ends.
 */
export async function startPeer(answer: (path: string) => PeerAnswer | Promise<PeerAnswer>): Promise<Peer> {
	return servePeer((req, res) => {
		const path = (req.url ?? "").split("?")[0] ?? "";
		// Drain the request body before answering, so a POST's bytes never reset the socket.
		req.resume();
		req.on("end", () => {
			void Promise.resolve(answer(path)).then(
				(reply) => {
					res.writeHead(reply.status, reply.headers ?? {});
					res.end(reply.body);
				},
				(err: unknown) => {
					res.writeHead(500);
					res.end(String(err));
				},
			);
		});
	});
}

/** A client of the fixture agent, under a fresh key pair, whose delivery fetch trusts the
 * run's test CA, with `opts` on top; and the key pair, the one its proofs of possession are
 * minted under. */
export async function peerClient(
	peer: Peer,
	opts: ClientOptions = {},
): Promise<{ client: Client; keys: CryptoKeyPair }> {
	const keys = await agentKeys();
	const client = createClient("https://exchange.test", {
		signer: { privKey: keys.privateKey, keyid: "agent.v1" },
		signatureAgent: "https://agent.test",
		agentPublicKey: keys.publicKey,
		ca: peer.ca,
		...opts,
	});
	return { client, keys };
}

/** Fetches `path` from `peer` through the delivery fetch of a client that trusts the run's
 * test CA (createContentFetch with `ca`), with a proof minted under a fresh agent key and
 * `opts` on top. */
export async function deliveredFrom(
	peer: Peer,
	path: string,
	opts: Partial<ContentFetchOptions> = {},
): Promise<Content> {
	const fetch = createContentFetch({ ca: peer.ca });
	return fetch(`${peer.url}${path}`, { keyPair: await agentKeys(), signatureAgent: "https://agent.test", ...opts });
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
export function manifestAnswer(peer: Peer): PeerAnswer {
	return { status: 200, body: manifestJson(peer.url), headers: JSON_TYPE };
}

/** One leg the SDK builds, as the private-CA cases (describeTrustLegs) and the in-process
 * trust cases drive it. Every such leg is listed once, in tests/trust-legs.ts. */
export interface Leg {
	/** The leg, as the test names it. */
	name: string;
	/** The path of a request the leg sends to the peer. */
	path: string;
	/** What the peer answers the request for each path with. */
	answer(peer: Peer, path: string): PeerAnswer | Promise<PeerAnswer>;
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
type Settled = { ok: true; value: unknown } | { ok: false; error: unknown };

/** Runs `run` and reports what it came to, whether it threw before it returned a promise
 * or the promise rejected. */
export async function settle(run: () => Promise<unknown>): Promise<Settled> {
	try {
		return { ok: true, value: await run() };
	} catch (error) {
		return { ok: false, error };
	}
}

async function peerFor(leg: Leg): Promise<Peer> {
	let peer: Peer | undefined;
	peer = await startPeer((path) => {
		if (peer === undefined) throw new Error("a request arrived before the peer was ready");
		return leg.answer(peer, path);
	});
	return peer;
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
