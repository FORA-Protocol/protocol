// The read's wiring over a real socket, which the address corpus cannot express as data:
// a non-2xx is surfaced as a status rather than a crash, the redirect chain is bounded to the
// shared cap, and a redirect out of https is refused. Cross-language parity: sdk/go
// TestPeerGuardedClientSurfacesNon2xx / TestPeerGuardedClientFollowsTheSharedRedirectCorpus
// / TestPeerGuardedClientRefusesRedirectScheme and sdk/python
// test_a_non_2xx_is_a_status_not_a_crash / test_a_redirect_to_ftp_is_a_directory_outage.
//
// A document read asks the transport not to follow and follows redirects itself (fetch.ts),
// calling the transport once per hop, so the read's own cap and scheme checks apply whatever
// transport it is given. The in-process origin is a loopback listener, which the guarded
// default refuses with no switch to turn that off, so the suite reaches it through an
// injected transport (httpsToLoopback), the way a deployment reaches a private origin.
import { describe, expect, it } from "vitest";

import { DirectoryUnavailable } from "../resolvers/errors.ts";
import { fetchSoft, fetchStrict } from "../resolvers/http.ts";
import { MAX_REDIRECTS } from "../resolvers/ssrf.ts";
import { rejection } from "./harness/client.ts";
import { listenAnswering, listenRedirectChain } from "./harness/loopback.ts";
import { httpsToLoopback } from "./harness/origin.ts";

const PATH = "/.well-known/x";

describe("the read over a real socket", () => {
	it("surfaces a non-2xx as a status, and the taxonomy classifies it (no crash)", async () => {
		// Regression parity with Python's opener bug: a non-2xx must not throw an unmapped
		// error. fetchStrict maps it to a fail-closed outage; fetchSoft drops the refresh
		// (revocation poller safe).
		const server = await listenAnswering(404, "nope");
		const url = `https://${server.host}${PATH}`;
		try {
			await expect(fetchStrict(httpsToLoopback, url)).rejects.toBeInstanceOf(DirectoryUnavailable);
			expect(await fetchSoft(httpsToLoopback, url)).toBeUndefined();
		} finally {
			await server.stop();
		}
	});

	it("bounds the redirect chain to the shared cap (follows at the cap, refuses one over)", async () => {
		const server = await listenRedirectChain();
		const base = `https://${server.host}`;
		try {
			expect(await fetchStrict(httpsToLoopback, `${base}/${MAX_REDIRECTS}`)).toBe("{}");
			await expect(fetchStrict(httpsToLoopback, `${base}/${MAX_REDIRECTS + 1}`)).rejects.toBeInstanceOf(
				DirectoryUnavailable,
			);
		} finally {
			await server.stop();
		}
	});

	it("refuses a redirect out of https (deny-by-default)", async () => {
		const refusals: [string, RegExp][] = [
			["ftp://ftp.example.com/secret", /a redirect to a ftp: URL/],
			["http://plain.example.com/secret", /a redirect from https to plaintext http/],
		];
		for (const [location, reason] of refusals) {
			const server = await listenAnswering(302, "", { location });
			try {
				const url = `https://${server.host}`;
				const err = await rejection(fetchStrict(httpsToLoopback, url), DirectoryUnavailable, location);
				expect(String(err), location).toMatch(reason);
			} finally {
				await server.stop();
			}
		}
	});
});
