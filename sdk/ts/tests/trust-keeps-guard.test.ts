// The trust parameter sits under the address guard, never in its place.
//
// `ca` replaces the roots a leg trusts and nothing else. These cases drive every leg in
// tests/harness/trust-legs.ts, the inventory the peer suite drives too, at the `blocked` target, a
// listener on 127.0.0.1 that counts the connections it accepts. A refusal before the dial makes none.
//
// With `ca` set to a well-formed root, every guarded leg must still refuse the loopback
// target with the guard's own refusal, before it opens a connection. The peer suite
// (scripts/peer-suites.sh) cannot show this: its peer has an address the guard passes, so a
// leg that dropped the guard when `ca` is set would still reach it. A leg built without the
// guard by design (marked `unguarded`) dials any address, so for it the case drives the peer and
// checks that it accepted the root and dialled.
//
// A `ca` that names no certificate is refused with a TypeError on every leg, when the
// transport or the client is built, before any connection.

import { describe } from "vitest";
import type { TrustRoots } from "../resolvers/index.ts";
import { settle } from "./harness/client.ts";
import { LOOPBACK } from "./harness/loopback.ts";
import { refusedByGuard } from "./harness/origin.ts";
import type { Target } from "./harness/peernet.ts";
import type { Blocked, Peer } from "./harness/peers.ts";
import { expect, test } from "./harness/test.ts";
import { TRUST_LEGS, UNUSED_CA } from "./harness/trust-legs.ts";

/** The blocked target as a leg's target: a leg takes https URLs, which the plaintext listener
 * never answers, so only its connection count is read. */
const targetOf = (blocked: Blocked): Target => ({
	name: LOOPBACK,
	host: blocked.host,
	url: `https://${blocked.host}`,
});

/** The peer as a leg's target. */
const peerTarget = (peer: Peer): Target => ({ name: peer.name, host: peer.host, url: peer.url });

describe("a leg with `ca` set to a well-formed root", () => {
	for (const leg of TRUST_LEGS) {
		if (leg.unguarded === true) {
			test(`${leg.name}, built without the guard by design, accepts the root and dials the target`, async ({
				peer,
			}) => {
				await settle(() => leg.drive(peerTarget(peer), { ca: UNUSED_CA }));
				expect(peer.connections, "the leg never dialled the target").toBeGreaterThan(0);
			});
			continue;
		}
		test(`${leg.name} still refuses a loopback target, before any connection`, async ({ blocked }) => {
			const outcome = await settle(() => leg.drive(targetOf(blocked), { ca: UNUSED_CA }));
			if (leg.soft === true) {
				expect(outcome).toEqual({ ok: true, value: undefined });
			} else {
				expect(outcome.ok, "the leg answered a loopback target").toBe(false);
				if (!outcome.ok)
					expect(refusedByGuard(outcome.error), `not the address check's refusal: ${String(outcome.error)}`).toBe(true);
			}
			expect(blocked.connections, "the leg dialled the loopback target").toBe(0);
		});
	}
});

/** Values of `ca` that name no certificate. */
const NO_CERTIFICATE: readonly [string, TrustRoots][] = [
	["an empty string", ""],
	["a blank string", " \n"],
	["a string with no certificate block", "not a certificate"],
	["an empty list", []],
	["a list holding an empty string", [""]],
	["a list with one entry that is no certificate", [UNUSED_CA, ""]],
];

describe("a `ca` that names no certificate", () => {
	for (const leg of TRUST_LEGS) {
		for (const [what, ca] of NO_CERTIFICATE) {
			test(`${leg.name} refuses ${what} with a TypeError, before any connection`, async ({ blocked }) => {
				const outcome = await settle(() => leg.drive(targetOf(blocked), { ca }));
				expect(outcome.ok, "the leg accepted a ca that names no certificate").toBe(false);
				if (!outcome.ok) {
					expect(outcome.error).toBeInstanceOf(TypeError);
					expect((outcome.error as TypeError).message).toBe(
						"ca names no certificate: each value must hold a PEM certificate block",
					);
				}
				expect(blocked.connections, "the leg dialled before it refused the ca").toBe(0);
			});
		}
	}
});
