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
import { TRUST_LEGS } from "./harness/trust-legs.ts";

/** A well-formed root that no server here presents: the `ca` of a leg that must refuse
 * before any handshake. Only its certificate is kept; its key was discarded. */
const UNUSED_CA = `-----BEGIN CERTIFICATE-----
MIIBvjCCAWWgAwIBAgIUBSal3FqT6isDk/IkQYpVcIBt23IwCgYIKoZIzj0EAwIw
NDEyMDAGA1UEAwwpRk9SQSBTREsgdGVzdCByb290LCBubyBzZXJ2ZXIgcHJlc2Vu
dHMgaXQwIBcNMjYxMTI5MjMzOTU5WhgPMjEyNjExMDUyMzM5NTlaMDQxMjAwBgNV
BAMMKUZPUkEgU0RLIHRlc3Qgcm9vdCwgbm8gc2VydmVyIHByZXNlbnRzIGl0MFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETz+8yXu4ic9TxUZ3YRP9UzyGOfaB35S5
aMW+3HVhOcg9VfzpzTEEhBT0KhlNRLGRaF8JWlDO/iETWM1kY/2CSqNTMFEwHQYD
VR0OBBYEFMleu1CK+dbI/FE4KeIvNnP4/sbIMB8GA1UdIwQYMBaAFMleu1CK+dbI
/FE4KeIvNnP4/sbIMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIg
ExmQWXEmUJbj2VL1X7bEQB+8C8XF+U5Fz8C2hwo+EOICIDTssHP06B/H52z2GaBr
ugOvDSerQL0zU5E7bnxsh20m
-----END CERTIFICATE-----
`;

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
					expect(refusedByGuard(outcome.error), `not the guard's refusal: ${String(outcome.error)}`).toBe(true);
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
