// The trust parameter sits under the address guard, never in its place.
//
// `ca` replaces the roots a leg trusts and nothing else. Every guarded leg that takes it
// must still refuse a loopback target with the guard's own refusal, before it opens a
// connection. The peer suite (scripts/peer-suites.sh) cannot show this: its peer has an
// address the guard passes, so a leg that dropped the guard when `ca` is set would still
// reach it. These are the guarded legs that take `ca`, each driven through its public face:
//
// - guardedFetchFromEnv(trust) and ssrfGuard(trust);
// - the Node entry's readers and the endpoint resolver, requirements reader and offer
//   directory fetch, each over a guardedFetchFromEnv built for it;
// - createWBAKeyResolver, over the always-guarded transport built for its roots;
// - the client's guarded send, default registration-requirements reader and delivery
//   fetch, each built with the client over its roots.
//
// The target is a plaintext origin on 127.0.0.1 that counts the connections it accepts. A
// leg that dialled it would make one, and then fail on the TLS handshake; a refusal by the
// guard makes none. The unguarded legs (the client's home send, createWellKnownKeyResolver)
// are not here: they dial loopback by design.
//
// A `ca` that names no certificate is refused with a TypeError when the transport or the
// client is built, on every builder.

import { Agent, request } from "undici";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { createClient } from "../client/index.ts";
import {
	createWBAKeyResolver,
	createWBAOfferDirectoryFetch,
	createWellKnownEndpointResolver,
	createWellKnownKeyResolver,
	createWellKnownRequirementsReader,
	guardedFetchFromEnv,
	readLicenseDocument,
	readManifest,
	readRevocationList,
	readWBADirectory,
	SsrfBlockedError,
	ssrfGuard,
	type TrustRoots,
} from "../resolvers/index.ts";
import { type Origin, startOrigin } from "./resolvers-harness.ts";
import { isolateSsrfEnv } from "./ssrf-env.ts";

isolateSsrfEnv();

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

/** The guard's refusal, as the delivery leg keeps it: that leg redacts its cause to a plain
 * Error carrying the message alone, because a delivery URL holds a credential. */
const GUARD_REFUSAL = /^SSRF guard: refusing to dial /;

/** Reports whether `err`, or an error in its cause chain, is the guard's refusal. */
function refusedByGuard(err: unknown): boolean {
	for (let e: unknown = err; e instanceof Error; e = e.cause) {
		if (e instanceof SsrfBlockedError || GUARD_REFUSAL.test(e.message)) return true;
	}
	return false;
}

const agent = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;

/** A client trusting `ca`, whose offer-derived leg routes every Exchange to `endpoint`. */
function client(ca: TrustRoots, endpoint = "https://exchange.test") {
	return createClient("https://exchange.test", {
		requester: { id: "agent-1", domain: "agent.example", type: "REQUESTER_TYPE_AGENT" },
		signer: { privKey: agent.privateKey, keyid: "agent-key" },
		agentPublicKey: agent.publicKey,
		signatureAgent: "https://agent.example",
		endpointResolver: { resolveEndpoint: async () => endpoint },
		ca,
	});
}

/** One guarded leg, driven at the origin with `ca` set. A soft leg answers a failed read
 * with undefined instead of an error, so only the connection count can show its refusal. */
interface GuardedLeg {
	name: string;
	drive: (origin: Origin, ca: TrustRoots) => Promise<unknown>;
	soft?: true;
}

const https = (origin: Origin, path = "/x") => `https://${origin.host}${path}`;

const LEGS: readonly GuardedLeg[] = [
	{ name: "guardedFetchFromEnv", drive: (o, ca) => guardedFetchFromEnv({ ca })(https(o)) },
	{
		name: "ssrfGuard, under the caller's own Agent",
		drive: async (o, ca) => {
			const dispatcher = new Agent({ connect: ssrfGuard({ ca }) });
			try {
				return await request(https(o), { dispatcher });
			} finally {
				await dispatcher.close();
			}
		},
	},
	{ name: "readManifest", drive: (o, ca) => readManifest(o.host, { ca }) },
	{ name: "readWBADirectory", drive: (o, ca) => readWBADirectory(o.host, { ca }) },
	{ name: "readRevocationList", drive: (o, ca) => readRevocationList(https(o), { ca }) },
	{
		name: "readLicenseDocument",
		drive: (o, ca) => readLicenseDocument({ uri: https(o), uri_digest: `sha256:${"0".repeat(64)}` }, { ca }),
	},
	{ name: "createWBAKeyResolver", drive: (o, ca) => createWBAKeyResolver({ ca }).resolve("tp", https(o, "")) },
	{
		name: "createWellKnownEndpointResolver",
		drive: (o, ca) => createWellKnownEndpointResolver({ ca }).resolveEndpoint(o.host),
	},
	{
		name: "createWellKnownRequirementsReader",
		drive: (o, ca) => createWellKnownRequirementsReader({ ca }).resolveRegistrationRequirements(o.host),
	},
	{
		name: "createWBAOfferDirectoryFetch",
		drive: (o, ca) => createWBAOfferDirectoryFetch({ ca, port: new URL(https(o)).port })("127.0.0.1"),
		soft: true,
	},
	{
		name: "the client's guarded send",
		drive: (o, ca) => client(ca, https(o, "")).reportUsage({ exchange: o.host, transaction_id: "t-1" }),
	},
	{
		name: "the client's default registration-requirements reader",
		drive: (o, ca) => client(ca).register({ exchange: o.host }),
	},
	{ name: "the client's delivery fetch", drive: (o, ca) => client(ca).fetch(https(o, "/content/a")) },
];

describe("a guarded leg with `ca` set", () => {
	let origin: Origin;
	beforeEach(async () => {
		origin = await startOrigin();
	});
	afterEach(async () => {
		await origin.close();
	});

	for (const leg of LEGS) {
		it(`${leg.name} still refuses a loopback target, before any connection`, async () => {
			const outcome = await leg.drive(origin, UNUSED_CA).then(
				(value) => ({ value }),
				(error: unknown) => ({ error }),
			);
			if (leg.soft === true) {
				expect(outcome).toEqual({ value: undefined });
			} else {
				expect(outcome, "the leg answered a loopback target").toHaveProperty("error");
				const { error } = outcome as { error: unknown };
				expect(refusedByGuard(error), `not the guard's refusal: ${String(error)}`).toBe(true);
			}
			expect(origin.connections(), "the leg dialled the loopback target").toBe(0);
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

/** Every builder that takes `ca`, built with it. */
const BUILDERS: readonly [string, (ca: TrustRoots) => unknown][] = [
	["guardedFetchFromEnv", (ca) => guardedFetchFromEnv({ ca })],
	["ssrfGuard", (ca) => ssrfGuard({ ca })],
	["createWBAKeyResolver", (ca) => createWBAKeyResolver({ ca })],
	["createWellKnownKeyResolver", (ca) => createWellKnownKeyResolver("https://keys.example/jwks.json", { ca })],
	["createWellKnownEndpointResolver", (ca) => createWellKnownEndpointResolver({ ca })],
	["createClient", (ca) => client(ca)],
];

describe("a `ca` that names no certificate", () => {
	for (const [builder, build] of BUILDERS) {
		for (const [what, ca] of NO_CERTIFICATE) {
			it(`${builder} refuses ${what} with a TypeError when it is built`, () => {
				const thrown = (() => {
					try {
						build(ca);
					} catch (err) {
						return err;
					}
					return undefined;
				})();
				expect(thrown).toBeInstanceOf(TypeError);
				expect((thrown as TypeError).message).toBe(
					"ca names no certificate: each value must hold a PEM certificate block",
				);
			});
		}
	}

	it("a well-formed root is accepted by every builder", () => {
		for (const [, build] of BUILDERS) expect(() => build(UNUSED_CA)).not.toThrow();
	});
});
