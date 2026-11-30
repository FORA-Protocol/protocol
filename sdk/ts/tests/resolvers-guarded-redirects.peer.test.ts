// The redirect policy of createGuardedFetch(), driven at a live TLS peer on the peer network
// (tests/peernet.ts) through the SDK's normal guarded path: no injected fetch, the address
// guard on, the peer trusted through the `ca` parameter alone.
//
// createGuardedFetch composes a dispatcher that follows nothing with the follower of
// resolvers/http.ts, which takes every answer through the document read's redirect step
// (resolvers/redirect.ts) and dials each hop as its own request through the guarded
// dispatcher. So these cases fail if a hop after the first stops going through the address
// guard, if the follower stops using the step, or if each hop gets a deadline of its own.

import { describe, expect, it } from "vitest";

import { createGuardedFetch, SsrfBlockedError } from "../resolvers/http.ts";
import { MAX_REDIRECTS } from "../resolvers/ssrf.ts";
import { refusalReason } from "../src/refusal.ts";
import { type Peer, type PeerAnswer, settle, startPeer } from "./peernet.ts";
import { countdownLocation, expectReservedRefusal, RESERVED_ROWS, urlHost } from "./resolvers-harness.ts";

/** A peer whose answer to each path may name the peer itself. */
async function peerAnswering(answer: (path: string, peer: Peer) => PeerAnswer | Promise<PeerAnswer>): Promise<Peer> {
	let peer: Peer | undefined;
	peer = await startPeer((path) => {
		if (peer === undefined) throw new Error("a request arrived before the peer was ready");
		return answer(path, peer);
	});
	return peer;
}

/** A redirect to `location`. */
function redirect(location: string, status = 302): PeerAnswer {
	return { status, body: "", headers: { location } };
}

/** A chain where /n redirects to /(n-1), relatively when `relative`, and /0 answers 200. */
function chain(relative: boolean): (path: string, peer: Peer) => PeerAnswer {
	return (path, peer) => {
		const location = countdownLocation(path);
		if (location === undefined) return { status: 200, body: "terminal" };
		return redirect(relative ? location : `${peer.url}${location}`);
	};
}

/** The message a refusal of the redirect step carries. */
function stepRefusal(reason: string, url: string): string {
	return `SSRF guard: refusing ${reason} for ${url}`;
}

describe("createGuardedFetch follows redirects through the document read's step", () => {
	it.each([false, true])("follows MAX_REDIRECTS hops and refuses the one past the cap (relative: %s)", async (rel) => {
		const peer = await peerAnswering(chain(rel));
		const fetchFn = createGuardedFetch({ ca: peer.ca });
		const within = await fetchFn(`${peer.url}/${MAX_REDIRECTS}`);
		expect(within.status).toBe(200);
		expect(await within.text()).toBe("terminal");
		expect(peer.paths(), "each hop is its own request").toHaveLength(MAX_REDIRECTS + 1);

		const past = `${peer.url}/${MAX_REDIRECTS + 1}`;
		const outcome = await settle(() => fetchFn(past));
		expect(outcome.ok, "the chain past the cap was answered").toBe(false);
		if (!outcome.ok) {
			expect(outcome.error).toBeInstanceOf(SsrfBlockedError);
			expect((outcome.error as Error).message).toBe(stepRefusal(`more than ${MAX_REDIRECTS} redirects`, past));
		}
		expect(peer.paths(), "the hop past the cap is never dialled").toHaveLength(2 * (MAX_REDIRECTS + 1));
	});

	it('is one hop for a call that asks for redirect: "manual"', async () => {
		const peer = await peerAnswering(chain(true));
		const resp = await createGuardedFetch({ ca: peer.ca })(`${peer.url}/3`, { redirect: "manual" });
		expect(resp.status).toBe(302);
		expect(peer.paths()).toEqual(["/3"]);
	});

	it("answers a 300 rather than following it, as the document read and Go and Python do", async () => {
		const peer = await peerAnswering((path, p) =>
			path === "/0" ? { status: 200, body: "" } : redirect(`${p.url}/0`, 300),
		);
		const resp = await createGuardedFetch({ ca: peer.ca })(`${peer.url}/choices`);
		expect(resp.status).toBe(300);
		expect(peer.paths()).toEqual(["/choices"]);
	});

	// A Location the step refuses for its scheme raises the scheme refusal, with its token,
	// before the target is dialled.
	it.each([
		["a step down to plaintext http", (p: Peer) => `http://${p.host}/0`, "http"],
		["a scheme that is not http(s)", () => "ftp://ftp.example/secret", "ftp"],
	])("refuses a redirect with %s for its scheme without dialling it", async (_name, location, scheme) => {
		const peer = await peerAnswering((path, p) => (path === "/0" ? { status: 200, body: "" } : redirect(location(p))));
		const outcome = await settle(() => createGuardedFetch({ ca: peer.ca })(`${peer.url}/start`));
		expect(outcome.ok, "the refused redirect was followed").toBe(false);
		if (!outcome.ok) {
			expect(outcome.error).toBeInstanceOf(SsrfBlockedError);
			expect((outcome.error as Error).message).toBe(`SSRF guard: refusing to dial disallowed scheme ${scheme}`);
			expect(refusalReason(outcome.error)).toBe("scheme_refused");
		}
		expect(peer.paths(), "only the redirecting hop reached the peer").toEqual(["/start"]);
	});

	// Each other Location the step refuses, refused before the target is dialled. These
	// carry no token yet, so each is told apart by the step's message.
	it.each([
		["credentials in the Location", (p: Peer) => `https://user:secret@${p.host}/0`, "a redirect carrying credentials"],
		["no Location at all", () => "", "a redirect with no Location"],
	])("refuses a redirect with %s without dialling it", async (_name, location, reason) => {
		const { error, url } = await refusedRedirect(location);
		expect(error).toBeInstanceOf(SsrfBlockedError);
		expect((error as Error).message).toBe(stepRefusal(reason, url));
	});

	// A Location that does not parse names no request: malformed_url, the token a request
	// URL that does not parse carries.
	it("refuses a redirect to an unparseable Location with malformed_url without dialling it", async () => {
		const { error } = await refusedRedirect(() => "https://[::1/");
		expect(refusalReason(error)).toBe("malformed_url");
	});
});

/** GET /start at a peer that redirects it to `location` and answers /0, assert the redirect
 * was refused with only the redirecting hop reaching the peer, and return the refusal and
 * the URL asked for. */
async function refusedRedirect(location: (p: Peer) => string): Promise<{ error: unknown; url: string }> {
	const peer = await peerAnswering((path, p) => (path === "/0" ? { status: 200, body: "" } : redirect(location(p))));
	const url = `${peer.url}/start`;
	const outcome = await settle(() => createGuardedFetch({ ca: peer.ca })(url));
	expect(peer.paths(), "only the redirecting hop reached the peer").toEqual(["/start"]);
	if (outcome.ok) throw new Error("the refused redirect was followed");
	return { error: outcome.error, url };
}

describe("createGuardedFetch re-checks the address of every hop", () => {
	// The first hop is the peer, on an address the guard passes. Its answer redirects to a
	// reserved address, so the refusal comes from the second hop's dial, through the same
	// guarded dispatcher as the first. Every row is held to its token, or to the outcome
	// this port's expected-failure file lists for it: the zoned literals, which the WHATWG
	// URL parser refuses, are no host a Location can name, so the step refuses such a
	// Location as malformed_url before any dial. A row whose entry is removed is held to
	// its own token here with no edit. An address refusal names the host it refused.
	it("refuses a redirect into each reserved address of the corpus at the dial", async () => {
		expect(RESERVED_ROWS.length, "the corpus has no reserved row").toBeGreaterThan(0);
		const byPath = new Map(RESERVED_ROWS.map((row) => [`/to/${row.name}`, row]));
		const peer = await peerAnswering((path) => {
			const row = byPath.get(path);
			return redirect(`https://${row === undefined ? "unknown.invalid" : urlHost(row.addr)}/latest/`);
		});
		const fetchFn = createGuardedFetch({ ca: peer.ca });
		for (const [path, row] of byPath) {
			const host = urlHost(row.addr);
			// A hop that went around the guard would wait on the network; the signal ends it.
			const outcome = await settle(() => fetchFn(`${peer.url}${path}`, { signal: AbortSignal.timeout(5000) }));
			expect(outcome.ok, `${path} was followed into ${host}`).toBe(false);
			if (!outcome.ok) {
				expectReservedRefusal(row, outcome.error);
				if (row.expected === undefined) {
					expect((outcome.error as Error).message, path).toContain(
						new URL(`https://${host}/`).hostname.replace(/^\[|\]$/g, ""),
					);
				}
			}
		}
		expect(peer.paths(), "each first hop reached the peer once").toEqual([...byPath.keys()]);
	}, 120_000);
});

describe("createGuardedFetch's deadline", () => {
	/** How long the peer holds each hop: four hops outlast the ten-second deadline of one
	 * call, and no single hop comes near it. */
	const HOLD_MS = 3000;

	it("covers the whole call, every redirect hop included", async () => {
		const peer = await peerAnswering(async (path, p) => {
			await new Promise((resolve) => setTimeout(resolve, HOLD_MS));
			return chain(false)(path, p);
		});
		const started = Date.now();
		const outcome = await settle(() => createGuardedFetch({ ca: peer.ca })(`${peer.url}/4`));
		const elapsed = Date.now() - started;
		// A deadline per hop would let all five hops through, at five times HOLD_MS.
		expect(outcome.ok, "the call outlived its deadline").toBe(false);
		if (!outcome.ok) expect((outcome.error as Error).name, String(outcome.error)).toBe("TimeoutError");
		expect(elapsed, "the call ended at its deadline").toBeLessThan(4 * HOLD_MS);
		expect(peer.paths(), "the fourth hop was the one cut off").toEqual(["/4", "/3", "/2", "/1"]);
	}, 30_000);
});
