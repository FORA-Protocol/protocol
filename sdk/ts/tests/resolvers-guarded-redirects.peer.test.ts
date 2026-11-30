// createGuardedFetch's own redirect policy, against a live peer (tests/peernet.ts).
//
// No fetch is injected: the guarded fetch dials the peer through its own pinned
// dispatcher, on an address the guard checks and passes, and trusts the run's test CA
// through `ca`. So these cases fail if createGuardedFetch stops composing
// followingRedirects over its dispatcher.

import { describe, expect, it } from "vitest";

import { createGuardedFetch, SsrfBlockedError } from "../resolvers/http.ts";
import { MAX_REDIRECTS } from "../resolvers/ssrf.ts";
import { type Peer, type PeerAnswer, startPeer } from "./peernet.ts";

/** A peer where /n redirects to /(n-1), /0 answers 200 and /plain redirects to the http
 * URL of /0. */
async function redirectChain(): Promise<Peer> {
	let peer: Peer | undefined;
	const redirect = (location: string): PeerAnswer => ({ status: 302, body: "", headers: { location } });
	peer = await startPeer((path) => {
		const url = peer?.url ?? "";
		if (path === "/plain") return redirect(`${url.replace(/^https:/, "http:")}/0`);
		const n = Number(path.slice(1));
		return n <= 0 ? { status: 200, body: "terminal" } : redirect(`${url}/${n - 1}`);
	});
	return peer;
}

describe("createGuardedFetch's own redirect policy", () => {
	it("follows MAX_REDIRECTS hops and answers with the 3xx past the cap", async () => {
		const peer = await redirectChain();
		const fetchFn = createGuardedFetch({ ca: peer.ca });
		const within = await fetchFn(`${peer.url}/${MAX_REDIRECTS}`);
		expect(within.status).toBe(200);
		expect(peer.paths().length, "each hop is its own request").toBe(MAX_REDIRECTS + 1);
		const past = await fetchFn(`${peer.url}/${MAX_REDIRECTS + 1}`);
		expect(past.status, "the hop past the cap is not followed").toBe(302);
		expect(peer.paths().length).toBe(2 * (MAX_REDIRECTS + 1));
	});

	it("refuses a redirect to http without dialing it", async () => {
		const peer = await redirectChain();
		const outcome = await createGuardedFetch({ ca: peer.ca })(`${peer.url}/plain`).catch((e: unknown) => e);
		expect(outcome).toBeInstanceOf(SsrfBlockedError);
		expect(String(outcome)).toMatch(/disallowed scheme http:/);
		expect(peer.paths(), "only the redirecting hop reached the peer").toEqual(["/plain"]);
	});
});
