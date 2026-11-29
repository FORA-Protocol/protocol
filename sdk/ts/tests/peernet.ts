// The peer harness: a live TLS peer the SDK reaches through its normal guarded path.
//
// Only the peer suite imports it (tests/**/*.peer.test.ts, run by `vitest run --mode peer`),
// and that suite runs only inside scripts/peer-suites.sh: a container on a Docker network
// of public address space, where PEER_NAME resolves through a hosts entry to the
// container's own address, which the SDK's SSRF guard passes, and where /peer-tls holds
// the run's test CA and a leaf for PEER_NAME that it signed. Nothing here relaxes the
// guard: the peer is served on an address the guard checks and passes, and the test CA is
// trusted only through the SDK's own `ca` parameter.

import { lookup } from "node:dns/promises";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { join } from "node:path";

import { describe, expect, it, onTestFinished } from "vitest";

import { blockedAddress } from "../resolvers/index.ts";

/** The name every peer is served under; the container's hosts entry maps it to itself. */
export const PEER_NAME = "peer.fora.test";

/** Where scripts/peer-suites.sh mounts the run's test CA and the peer's leaf. */
const TLS_DIR = "/peer-tls";

/** One request the peer received. */
export interface PeerHit {
	method: string;
	path: string;
	/** The Host header: the authority the client addressed. */
	host: string;
}

/** What the peer answers a request with. */
export interface PeerAnswer {
	status: number;
	body: string;
	headers?: Record<string, string>;
}

/** A live TLS peer, closed when the test that started it ends. */
export interface Peer {
	/** `https://peer.fora.test:<port>`, the port left out when it is 443. */
	url: string;
	/** `peer.fora.test:<port>`, the authority a bare-host face takes, the port left out
	 * when it is 443. */
	host: string;
	/** The run's test CA, as one PEM certificate: the value of an SDK `ca` parameter. */
	ca: string;
	/** Every request the peer received, in order. */
	hits(): readonly PeerHit[];
	/** How many TCP connections the peer accepted. A dial the guard refused makes none, so
	 * a connection with no request is a dial that reached the peer and stopped before a
	 * request: a TLS handshake the client refused. */
	connections(): number;
}

/** The run's TLS material, or a failure that says how to get it: outside the peer network
 * there is none, and a peer test fails rather than skips. */
function tlsMaterial(): { ca: string; cert: string; key: string } {
	try {
		return {
			ca: readFileSync(join(TLS_DIR, "ca.pem"), "utf8"),
			cert: readFileSync(join(TLS_DIR, "leaf.pem"), "utf8"),
			key: readFileSync(join(TLS_DIR, "leaf.key"), "utf8"),
		};
	} catch (err) {
		throw new Error(
			`no peer TLS material at ${TLS_DIR} (${String(err)}): the peer tests run only on the peer ` +
				"network; run scripts/peer-suites.sh ts from the repository root",
		);
	}
}

/** The address PEER_NAME resolves to, checked through the SDK's own classifier: a peer the
 * guard would refuse cannot stand for one the SDK reaches through its guarded path. */
async function guardedPeerAddress(): Promise<string> {
	const records = await lookup(PEER_NAME, { all: true }).catch((err: unknown) => {
		throw new Error(`${PEER_NAME} does not resolve (${String(err)}); run scripts/peer-suites.sh ts`);
	});
	const blocked = records.filter((r) => blockedAddress(r.address)).map((r) => r.address);
	if (blocked.length > 0) {
		throw new Error(
			`${PEER_NAME} resolves to ${blocked.join(", ")}, which the SDK's SSRF guard blocks ` +
				"(blockedAddress); the peer network must use public address space (scripts/peer-net.sh)",
		);
	}
	const first = records[0];
	if (first === undefined) throw new Error(`${PEER_NAME} resolves to no address`);
	return first.address;
}

/**
 * startPeer serves `answer` over TLS, with the run's leaf, on the address PEER_NAME
 * resolves to: on port 0, unless `port` names one, for a face that dials only the default
 * port (443). It must be called inside a test: the peer closes when that test ends.
 */
export async function startPeer(
	answer: (hit: PeerHit) => PeerAnswer | Promise<PeerAnswer>,
	{ port = 0 }: { port?: number } = {},
): Promise<Peer> {
	const tls = tlsMaterial();
	const address = await guardedPeerAddress();
	const hits: PeerHit[] = [];
	let connections = 0;
	const server = createServer({ cert: tls.cert, key: tls.key }, (req, res) => {
		const hit = { method: req.method ?? "", path: req.url ?? "", host: req.headers.host ?? "" };
		hits.push(hit);
		// Drain the request body before answering, so a POST's bytes never reset the socket.
		req.resume();
		req.on("end", () => {
			void Promise.resolve(answer(hit)).then(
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
	server.on("connection", () => {
		connections += 1;
	});
	await new Promise<void>((resolve) => server.listen(port, address, resolve));
	onTestFinished(
		() =>
			new Promise<void>((resolve) => {
				server.closeAllConnections();
				server.close(() => resolve());
			}),
	);
	const bound = (server.address() as AddressInfo).port;
	const host = bound === 443 ? PEER_NAME : `${PEER_NAME}:${bound}`;
	return {
		url: `https://${host}`,
		host,
		ca: tls.ca,
		hits: () => hits,
		connections: () => connections,
	};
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
	for (let e: unknown = err; e instanceof Error; e = e.cause) {
		const code = (e as { code?: unknown }).code;
		if (code === UNTRUSTED_CHAIN || e.message.includes(UNTRUSTED_CHAIN_MESSAGE)) return true;
	}
	return false;
}

/** One leg the SDK builds, as a private-CA test drives it. */
export interface TrustLeg {
	/** The leg, as the test names it. */
	name: string;
	/** The port the peer listens on, for a face that reaches only the default port. */
	port?: number;
	/** The path of the first request the leg sends. */
	path: string;
	/** What the peer answers each request with. */
	answer(peer: Peer, hit: PeerHit): PeerAnswer | Promise<PeerAnswer>;
	/** Drives the leg through the public API: `ca` is the trust parameter, or absent. */
	run(peer: Peer, ca: string | undefined): Promise<unknown>;
	/** Set for a leg that answers a failed read with undefined instead of an error: its
	 * refusal is observed at the peer alone. */
	soft?: true;
	/** Checks what the leg returned once it reached the peer. */
	accepted(value: unknown, peer: Peer): void;
}

/** What a leg's run came to: its value, or the error it threw. */
type Settled = { ok: true; value: unknown } | { ok: false; error: unknown };

async function settle(run: () => Promise<unknown>): Promise<Settled> {
	try {
		return { ok: true, value: await run() };
	} catch (error) {
		return { ok: false, error };
	}
}

async function peerFor(leg: TrustLeg): Promise<Peer> {
	let peer: Peer | undefined;
	peer = await startPeer(
		(hit) => {
			if (peer === undefined) throw new Error("a request arrived before the peer was ready");
			return leg.answer(peer, hit);
		},
		leg.port === undefined ? {} : { port: leg.port },
	);
	return peer;
}

/**
 * describeTrustLegs writes the two private-CA cases for each leg: without the trust
 * parameter, the leg's TLS check refuses the test CA, so a dial reaches the peer and no
 * request does; with it set to the test CA, the request reaches the peer and the leg
 * returns what the peer served.
 */
export function describeTrustLegs(legs: readonly TrustLeg[]): void {
	for (const leg of legs) {
		describe(leg.name, () => {
			it("refuses the test-CA peer without the trust parameter", async () => {
				const peer = await peerFor(leg);
				const outcome = await settle(() => leg.run(peer, undefined));
				expect(peer.connections(), "the leg never dialled the peer").toBeGreaterThan(0);
				expect(peer.hits(), "a request reached the peer over an untrusted chain").toEqual([]);
				if (leg.soft === true) {
					expect(outcome).toEqual({ ok: true, value: undefined });
				} else {
					expect(outcome.ok, "the leg succeeded over an untrusted chain").toBe(false);
					if (!outcome.ok) expect(untrustedChain(outcome.error), String(outcome.error)).toBe(true);
				}
			});

			it("reaches the test-CA peer with the trust parameter set to the test CA", async () => {
				const peer = await peerFor(leg);
				const outcome = await settle(() => leg.run(peer, peer.ca));
				expect(peer.hits()[0]?.path, "no request reached the peer").toBe(leg.path);
				if (!outcome.ok) throw outcome.error;
				leg.accepted(outcome.value, peer);
			});
		});
	}
}
