// What the shared corpus does not carry about the endpoint resolver's DEFAULT transport.
// Which outcome the default gives for a loopback, private or link-local address and for
// plain http is pinned across the three languages by resolver-default-vectors.json
// (resolver-defaults.parity.test.ts). The cases here are the ones that corpus does not
// express: a host NAME that resolves to a reserved address, IPv4 and IPv6, rather than an
// IP literal. The injected transport used exactly as given, and the guarded transport built
// once per resolver rather than per resolve, are in
// resolvers-wellknown-endpoint-default-transport.test.ts. Python pins the same three cases in
// test_resolvers_wellknown_endpoint_guarded_default.py.
//
// Nothing in the SDK is mocked. The run's hosts file maps each name to its reserved address
// (RESERVED_NAMES in the harness), no peer listens there, and each case first shows that
// the name resolves to that address, so the refusal is the guard's answer to a reserved
// address and not to a name that does not resolve.

import { describe } from "vitest";
import { createWellKnownEndpointResolver, DirectoryUnavailable, SsrfBlockedError } from "../resolvers/index.ts";
import { refusalReason } from "../src/refusal.ts";
import { rejection } from "./harness/client.ts";
import { RESERVED_NAMES, resolvesTo } from "./harness/peer-material.ts";
import { expect, test } from "./harness/test.ts";

/** The rejection a resolve ends in, asserted to be a guard refusal: a DirectoryUnavailable
 * (a failed read, the only retryable exit) caused by the guarded transport's
 * SsrfBlockedError, so a refusal for any other reason does not pass. */
async function expectGuardRefusal(resolve: Promise<unknown>): Promise<SsrfBlockedError> {
	const err = await rejection(resolve, DirectoryUnavailable);
	const cause = err.cause;
	expect(cause).toBeInstanceOf(SsrfBlockedError);
	return cause as SsrfBlockedError;
}

describe("createWellKnownEndpointResolver default transport", () => {
	for (const { label, host, address } of RESERVED_NAMES) {
		test(`refuses an Exchange whose name resolves to a ${label} address`, async () => {
			expect(await resolvesTo(host), `${host} must resolve to ${address} in the run's hosts file`).toContain(address);
			const r = createWellKnownEndpointResolver();
			const refusal = await expectGuardRefusal(r.resolveEndpoint(host));
			expect(refusalReason(refusal)).toBe("address_refused");
			// The generic refusal: it names the host, never the address it resolved to.
			expect(refusal.message).toBe(`refusing to dial "${host}" (SSRF guard)`);
		});
	}
});
