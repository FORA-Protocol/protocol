// The peer harness: a live TLS peer the SDK reaches through its normal guarded path.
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

import { createServer } from "node:https";

import { describe, expect, it, onTestFinished } from "vitest";

import { settle } from "./client.ts";
import { causedBy, countConnections, listenOn } from "./loopback.ts";
import { guardedPeerAddress, leafName, tlsMaterial } from "./peer-material.ts";
import type { Leg, PeerAnswer, Target } from "./trust-legs.ts";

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
 * startPeer serves `answer`, given each request's path, over TLS, with the run's leaf, on a
 * free port of the address the leaf's name resolves to. It must be called inside a test: the
 * peer closes when that test ends.
 */
export async function startPeer(answer: (path: string) => PeerAnswer | Promise<PeerAnswer>): Promise<Peer> {
	const tls = tlsMaterial();
	const name = leafName(tls.cert);
	const address = await guardedPeerAddress(name);
	const paths: string[] = [];
	const server = createServer({ cert: tls.cert, key: tls.key }, (req, res) => {
		const path = (req.url ?? "").split("?")[0] ?? "";
		paths.push(path);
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
	const connections = countConnections(server);
	const listening = await listenOn(server, address);
	onTestFinished(listening.stop);
	const host = `${name}:${new URL(listening.url).port}`;
	return {
		name,
		url: `https://${host}`,
		host,
		ca: tls.ca,
		paths: () => paths,
		connections,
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
	const refused = (e: Error) =>
		(e as { code?: unknown }).code === UNTRUSTED_CHAIN || e.message.includes(UNTRUSTED_CHAIN_MESSAGE);
	return causedBy(err, refused) !== undefined;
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
