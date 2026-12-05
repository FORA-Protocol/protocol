// The trust legs' driver: what a leg is driven at, and the private-CA cases every leg runs
// against a live test-CA peer (the `peer` fixture of harness/test.ts, served by harness/peers.ts).
//
// That suite runs only inside scripts/peer-suites.sh: a container on a Docker network of
// public address space, where /peer-tls holds the run's test CA and a leaf it signed, and where
// the cast's names resolve through hosts entries to the container's own address, which the
// SDK's SSRF guard passes. Nothing here relaxes the guard: the peer is served on an address
// the guard checks and passes, and the test CA is trusted only through the SDK's own `ca`
// parameter.

import type { ForaCallError } from "@fora-protocol/sdk-l1/client";
import { describe } from "vitest";

import type { TrustOptions } from "../../resolvers/index.ts";
import { Answer } from "./answers.ts";
import { callError, settle } from "./client.ts";
import type { NewClient } from "./clients.ts";
import { causedBy, MANIFEST_HEADERS, manifestJson } from "./origin.ts";
import type { Peer, Responder } from "./peers.ts";
import { expect, test } from "./test.ts";

/** What a leg is driven at: the peer in the peer suite, or an in-process target. */
export interface Target {
	/** The target's host name, without a port. */
	name: string;
	/** `https://<name>:<port>`. */
	url: string;
	/** `<name>:<port>`, the authority a bare-host face takes. */
	host: string;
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
	return Answer.bytes(manifestJson(peer.url), 200, MANIFEST_HEADERS);
}

/** One leg the SDK builds, as the private-CA cases (describeTrustLegs) and the in-process
 * trust cases drive it. Every such leg is listed once, in tests/harness/trust-legs.ts. */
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

/** `peer`, answering each request as `leg` says. */
function answering(peer: Peer, leg: Leg): Peer {
	return peer.answer((request) => leg.answer(peer, request.path));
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
			test("refuses the test-CA peer without the trust parameter", async ({ peer: served }) => {
				const peer = answering(served, leg);
				const outcome = await settle(() => leg.drive(peer, {}));
				expect(peer.connections, "the leg never dialled the peer").toBeGreaterThan(0);
				expect(peer.requests, "a request reached the peer over an untrusted chain").toEqual([]);
				if (leg.soft === true) {
					expect(outcome).toEqual({ ok: true, value: undefined });
				} else {
					expect(outcome.ok, "the leg succeeded over an untrusted chain").toBe(false);
					if (!outcome.ok) expect(untrustedChain(outcome.error), String(outcome.error)).toBe(true);
				}
			});

			// `ca` takes one PEM certificate or a list of them; each form names the test CA.
			for (const [form, ca] of [
				["one certificate", (peer: Peer) => peer.trust],
				["a list of certificates", (peer: Peer) => [peer.trust]],
			] as const) {
				test(`reaches the test-CA peer with the trust parameter set to the test CA, as ${form}`, async ({
					peer: served,
				}) => {
					const peer = answering(served, leg);
					const outcome = await settle(() => leg.drive(peer, { ca: ca(peer) }));
					const why = outcome.ok ? "the leg returned" : `the leg threw ${String(outcome.error)}`;
					const paths = peer.requests.map((r) => r.path);
					expect(paths, `no request for ${leg.path} reached the peer (${why})`).toContain(leg.path);
					if (!outcome.ok) throw outcome.error;
					leg.accepted(outcome.value, peer);
				});
			}
		});
	}
}

/** The ForaCallError a delivery fetch of `path` on `peer` ends in, when `peer` answers every
 * request with `answer` and `client` is the `client` fixture. It fails the test unless the
 * peer received exactly that request, since a failure before the peer would be a failure for
 * another reason. */
export async function fetchFails(
	peer: Peer,
	client: NewClient,
	answer: Answer | Responder,
	path = "/doc",
): Promise<ForaCallError> {
	peer.answer(answer);
	const err = await callError(client(peer).fetch(peer.urlFor(path)));
	expect(
		peer.requests.map((request) => request.path),
		"the fetch never reached the peer",
	).toEqual([path]);
	return err;
}
