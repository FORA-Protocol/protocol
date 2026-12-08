// `WBAKeyResolver.revoked` finds the list it answers from by directory identity. A
// snapshot is stored under the host a fetch spelled, and a caller may name the same
// directory another way — an offer's bare exchange domain, an origin with :443 written
// out, different letter case. Those name the same party under the request-recipient
// identity rule, so they must reach the same list: matching the spelling only would
// read a revoked key as unrevoked. A subdomain is a different party and never borrows
// the list. Port of the Go TestRevokedMatchesTheDirectoryIdentity.
//
// The directory lists no key, so it carries no response signature to bind to a host. It is
// served on the peer network, so its identity carries the peer's port: the default-port
// spellings (an origin or bare host with no port, and :443 written out) name another party
// than a peer on a port of its own, and are pinned as such by the shared host vectors
// instead.
import { describe } from "vitest";
import { createWBAKeyResolver } from "../resolvers/index.ts";
import { REVOCATION_PATH, revocations } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

const AS_OF = "2026-05-01T12:00:00Z";

describe("WBAKeyResolver.revoked matches the directory identity", () => {
	test("reaches one directory's list by any spelling of its identity, and only that list", async ({
		origin,
		clock,
	}) => {
		origin.directory({ keys: [], revocation_url: origin.urlFor(REVOCATION_PATH) });
		origin.revocations(revocations(AS_OF, ["tp"]));

		const r = createWBAKeyResolver({ ca: origin.trust, now: clock(AS_OF).now });
		// A keyless directory resolves nothing, yet its list loads.
		expect(await r.resolve("unknown", origin.url)).toBeUndefined();

		const { host, name } = origin;
		const port = host.slice(name.length);
		const cases: [string, string, boolean][] = [
			["tp", origin.url, true],
			["tp", host, true],
			["tp", `https://${name.toUpperCase()}${port}`, true],
			["tp", `https://sub.${host}`, false],
			["tp", `https://fora.test${port}`, false],
			["tp", `https://${name}:${Number(port.slice(1)) + 1}`, false],
			["other", origin.url, false],
			["tp", "", false],
			["", origin.url, false],
		];
		for (const [keyId, directory, want] of cases) {
			expect(r.revoked(keyId, directory), `${keyId} @ ${directory}`).toBe(want);
		}
	});
});
