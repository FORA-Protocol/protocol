// The redirect policy of createGuardedFetch(), driven at a live TLS peer on the peer network
// (harness/peers.ts) through the SDK's normal guarded path: no injected fetch, the address
// guard on, the peer trusted through the `ca` parameter alone.
//
// createGuardedFetch composes a dispatcher that follows nothing with the follower of
// resolvers/http.ts, which takes every answer through the document read's redirect step
// (resolvers/redirect.ts) and dials each hop as its own request through the guarded
// dispatcher. So these cases fail if a hop after the first stops going through the address
// guard, if the follower stops using the step, or if each hop gets a deadline of its own.
//
// Two scheme corpora are replayed here too, on another client: the one
// createWellKnownKeyResolver builds by default, which dials http and https with no address
// guard. Each row of the scheme corpus is a read of a URL of the row's scheme at a live
// peer. Each row of the redirect-scheme corpus is one live redirect, from a peer of the
// row's `from` scheme to a target of its `to` scheme. Both are held to the row's token.

import { describe } from "vitest";

import { createGuardedFetch, SsrfBlockedError } from "../resolvers/http.ts";
import { createWellKnownKeyResolver } from "../resolvers/index.ts";
import { RefusalError, refusalReason } from "../src/refusal.ts";
import { Answer } from "./harness/answers.ts";
import { type Settled, settle } from "./harness/client.ts";
import { ACCEPTED, callOutcome, cases, expectedOutcome, refusalOutcome } from "./harness/corpus.ts";
import {
	expectReservedRefusal,
	REDIRECT_CAP,
	REDIRECT_CHAINS,
	REDIRECT_SCHEME_ROWS,
	RESERVED_ROWS,
	SCHEME_ROWS,
	urlHost,
} from "./harness/corpus-ssrf.ts";
import type { KeyPair } from "./harness/keys.ts";
import { countdownLocation } from "./harness/loopback.ts";
import { JWKS_PATH, jwks, jwksEntry } from "./harness/origin.ts";
import type { Peer, Responder } from "./harness/peers.ts";
import { expect, test } from "./harness/test.ts";

/** The paths `peer` received, in order. */
function pathsOf(peer: Peer): string[] {
	return peer.requests.map((request) => request.path);
}

/** A chain where /n redirects to /(n-1), relatively when `relative`, and /0 answers 200. */
function chain(relative: boolean, peer: Peer): Responder {
	return (request) => {
		const location = countdownLocation(request.path);
		if (location === undefined) return Answer.bytes("terminal");
		return Answer.redirect(relative ? location : `${peer.url}${location}`);
	};
}

// Each chain of the shared corpus is followed to its 200 or refused with the row's token,
// after the cap's hops, the hop past the cap never dialled; relative and absolute Locations
// alike.
describe("createGuardedFetch follows or refuses each chain of the shared redirect corpus", () => {
	test("the redirect corpus has a row", () => {
		expect(REDIRECT_CHAINS.length).toBeGreaterThan(0);
	});

	for (const v of REDIRECT_CHAINS) {
		for (const relative of [false, true]) {
			test(`ssrf-redirect#${v.name} (relative: ${relative})`, async ({ peer }) => {
				peer.answer(chain(relative, peer));
				const fetchFn = createGuardedFetch({ ca: peer.trust });
				const { outcome, value: resp } = await callOutcome(() => fetchFn(`${peer.url}/${v.hops}`));
				expect(outcome).toBe(v.outcome);
				if (resp !== undefined) expect(await resp.text(), "the chain ends at the terminal 200").toBe("terminal");
				expect(pathsOf(peer), "each hop is its own request").toHaveLength(Math.min(v.hops, REDIRECT_CAP) + 1);
			});
		}
	}
});

describe("createGuardedFetch follows redirects through the document read's step", () => {
	test('is one hop for a call that asks for redirect: "manual"', async ({ peer }) => {
		peer.answer(chain(true, peer));
		const resp = await createGuardedFetch({ ca: peer.trust })(`${peer.url}/3`, { redirect: "manual" });
		expect(resp.status).toBe(302);
		expect(pathsOf(peer)).toEqual(["/3"]);
	});

	test("answers a 300 rather than following it, as the document read and Go and Python do", async ({ peer }) => {
		peer.answer((request) => (request.path === "/0" ? Answer.bytes("") : Answer.redirect(`${peer.url}/0`, 300)));
		const resp = await createGuardedFetch({ ca: peer.trust })(`${peer.url}/choices`);
		expect(resp.status).toBe(300);
		expect(pathsOf(peer)).toEqual(["/choices"]);
	});

	// A Location the step refuses for its scheme raises the scheme refusal, with its token,
	// before the target is dialled.
	for (const [name, location, scheme] of [
		["a step down to plaintext http", (p: Peer) => `http://${p.host}/0`, "http"],
		["a scheme that is not http(s)", () => "ftp://ftp.example/secret", "ftp"],
	] as const) {
		test(`refuses a redirect with ${name} for its scheme without dialling it`, async ({ peer }) => {
			const error = await refusedRedirect(peer, location);
			expect(error).toBeInstanceOf(SsrfBlockedError);
			expect((error as Error).message).toBe(`refusing to dial disallowed scheme "${scheme}"`);
			expect(refusalReason(error)).toBe("scheme_refused");
		});
	}

	// A Location that carries credentials would send a different request from the one the
	// URL names: redirect_refused, before the target is dialled.
	test("refuses a redirect with credentials in the Location with redirect_refused without dialling it", async ({
		peer,
	}) => {
		const error = await refusedRedirect(peer, (p) => `https://user:secret@${p.host}/0`);
		expect(error).toBeInstanceOf(RefusalError);
		expect(error).not.toBeInstanceOf(SsrfBlockedError);
		expect(refusalReason(error)).toBe("redirect_refused");
	});

	test("answers a redirect with no Location rather than refusing it, as Go and Python do", async ({ peer }) => {
		peer.answer(Answer.bytes("", 302));
		const resp = await createGuardedFetch({ ca: peer.trust })(`${peer.url}/start`);
		expect(resp.status).toBe(302);
		expect(pathsOf(peer)).toEqual(["/start"]);
	});

	// A Location that does not parse names no request: malformed_url, the token a request
	// URL that does not parse carries.
	test("refuses a redirect to an unparseable Location with malformed_url without dialling it", async ({ peer }) => {
		const error = await refusedRedirect(peer, () => "https://[::1/");
		expect(refusalReason(error)).toBe("malformed_url");
	});
});

/** GET /start at `peer`, which redirects it to `location` and answers /0, assert the redirect
 * was refused with only the redirecting hop reaching the peer, and return the refusal. */
async function refusedRedirect(peer: Peer, location: (p: Peer) => string): Promise<unknown> {
	peer.answer((request) => (request.path === "/0" ? Answer.bytes("") : Answer.redirect(location(peer))));
	const outcome = await settle(() => createGuardedFetch({ ca: peer.trust })(`${peer.url}/start`));
	expect(pathsOf(peer), "only the redirecting hop reached the peer").toEqual(["/start"]);
	if (outcome.ok) throw new Error("the refused redirect was followed");
	return outcome.error;
}

/** What resolving k1 through createWellKnownKeyResolver's default client at `url` comes to,
 * trusting the run's CA alone. */
function readKey(url: string, target: Peer): Promise<Settled> {
	return settle(() => createWellKnownKeyResolver(url, { ca: target.trust }).resolve("k1"));
}

/** Asserts that `read` came to the outcome the row at `pointer` records, or the one this
 * port's expected-failure file lists for it, by the token. An accepted read reached
 * `target`'s JWKS_PATH and resolved its key; a refused one never dialled `target`. */
function expectKeyRead(pointer: string, outcome: string, read: Settled, target: Peer, key: KeyPair): void {
	const want = expectedOutcome(pointer, outcome);
	const error = read.ok ? undefined : read.error;
	expect(refusalOutcome(error), String(error)).toBe(want);
	if (want === ACCEPTED) {
		expect(pathsOf(target), "the target was reached").toEqual([JWKS_PATH]);
		expect(read).toEqual({ ok: true, value: key.pub });
	} else {
		expect(target.connections, "the refused target was dialled").toBe(0);
		expect(pathsOf(target)).toEqual([]);
	}
}

/** `peer`, serving the JWKS of `key` at every path. */
function serveKey(peer: Peer, key: KeyPair): Peer {
	return peer.answer(Answer.json(jwks([jwksEntry("k1", String(key.jwk.x))])));
}

// Each URL names a live peer, served in plaintext for the http row, at JWKS_PATH: by its host
// and port when the row's `port` is set, and by its name alone when not, as a file URL has no
// port. A refused row's peer is a TLS peer, which a read that went past the scheme check
// could dial.
describe("createWellKnownKeyResolver's default client reads a URL of each scheme as the scheme corpus records", () => {
	test("the corpus has an accepted row and a refused row", () => {
		expect(new Set(SCHEME_ROWS.map((row) => row.outcome === ACCEPTED)).size).toBe(2);
	});

	for (const { pointer, row } of cases("ssrf-scheme", SCHEME_ROWS)) {
		test(pointer, async ({ peers, keys }) => {
			const key = await keys("jwks-key");
			const peer = serveKey(await peers("peer", { plaintext: row.scheme.toLowerCase() === "http" }), key);
			const read = await readKey(`${row.scheme}://${row.port ? peer.host : peer.name}${JWKS_PATH}`, peer);
			expectKeyRead(pointer, row.outcome, read, peer, key);
		});
	}
});

// The start peer is served in plaintext for a row from http, and the target peer for a row to
// http; a target of any other scheme is named by a TLS peer's host. The start peer answers
// every path with a 302 to the target's JWKS. The start peer's record of /start shows the
// redirect was served before the target's outcome is read.
describe("createWellKnownKeyResolver's default client follows or refuses each hop of the redirect-scheme corpus", () => {
	test("the corpus has an accepted row and a refused row", () => {
		expect(new Set(REDIRECT_SCHEME_ROWS.map((row) => row.outcome === ACCEPTED)).size).toBe(2);
	});

	for (const { pointer, row } of cases("ssrf-redirect-scheme", REDIRECT_SCHEME_ROWS)) {
		test(pointer, async ({ peers, keys }) => {
			const key = await keys("jwks-key");
			const target = serveKey(await peers("publisher", { plaintext: row.to === "http" }), key);
			const start = await peers("peer", { plaintext: row.from === "http" });
			start.answer(Answer.redirect(`${row.to}://${target.host}${JWKS_PATH}`));
			expect(start.url.startsWith(`${row.from}://`), start.url).toBe(true);
			const read = await readKey(`${start.url}/start`, target);
			// A plaintext start URL is refused before it is dialled, as every request is that is not
			// https; an https one is read, and its redirect is the hop the row judges.
			expect(pathsOf(start), "the start URL's peer").toEqual(row.from === "https" ? ["/start"] : []);
			expectKeyRead(pointer, row.outcome, read, target, key);
		});
	}
});

// The configured address is the operator's, so the key resolver dials it with no address guard; where a
// redirect leads is the server's choice, so a hop to another host or port is dialled through the guard.
describe("createWellKnownKeyResolver's default client guards a redirect off the configured origin", () => {
	test("a redirect to another origin is refused for its address, and never dialled", async ({ peer, blocked }) => {
		peer.answer(Answer.redirect(`https://${blocked.host}${JWKS_PATH}`));
		const read = await settle(() => createWellKnownKeyResolver(`${peer.url}/start`, { ca: peer.trust }).resolve("k1"));

		expect(read.ok, "the redirect was followed").toBe(false);
		if (!read.ok) expect(refusalReason(read.error), String(read.error)).toBe("address_refused");
		expect(pathsOf(peer), "the configured origin was read").toEqual(["/start"]);
		expect(blocked.connections, "the refused origin was dialled").toBe(0);
	});

	test("a redirect inside the configured origin is followed: the control", async ({ peer, keys }) => {
		const key = await keys("jwks-key");
		peer.answer((request) =>
			request.path === JWKS_PATH
				? Answer.json(jwks([jwksEntry("k1", String(key.jwk.x))]))
				: Answer.redirect(`${peer.url}${JWKS_PATH}`),
		);
		const read = await readKey(`${peer.url}/start`, peer);
		expect(read).toEqual({ ok: true, value: key.pub });
	});
});

describe("createGuardedFetch re-checks the address of every hop", () => {
	// The first hop is the peer, on an address the guard passes. Its answer redirects to a
	// reserved address, so the refusal comes from the second hop's dial, through the same
	// guarded dispatcher as the first. Every row is held to its token, or to the outcome
	// this port's expected-failure file lists for it: the zoned literals, which the WHATWG
	// URL parser refuses, are no host a Location can name, so the step refuses such a
	// Location as malformed_url before any dial. A row whose entry is removed is held to
	// its own token here with no edit. An address refusal names the host it refused.
	test("refuses a redirect into each reserved address of the corpus at the dial", async ({ peer }) => {
		expect(RESERVED_ROWS.length, "the corpus has no reserved row").toBeGreaterThan(0);
		const byPath = new Map(RESERVED_ROWS.map((row) => [`/to/${row.name}`, row]));
		peer.answer((request) => {
			const row = byPath.get(request.path);
			return Answer.redirect(`https://${row === undefined ? "unknown.invalid" : urlHost(row.addr)}/latest/`);
		});
		const fetchFn = createGuardedFetch({ ca: peer.trust });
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
		expect(pathsOf(peer), "each first hop reached the peer once").toEqual([...byPath.keys()]);
	}, 120_000);
});

describe("createGuardedFetch's deadline", () => {
	/** How long the peer holds each hop: four hops outlast the ten-second deadline of one
	 * call, and no single hop comes near it. */
	const HOLD_MS = 3000;

	test("covers the whole call, every redirect hop included", async ({ peer, clock }) => {
		const real = clock();
		const hop = chain(false, peer);
		peer.answer(async (request) => {
			await new Promise((resolve) => setTimeout(resolve, HOLD_MS));
			return hop(request);
		});
		const started = real.wall();
		const outcome = await settle(() => createGuardedFetch({ ca: peer.trust })(`${peer.url}/4`));
		const elapsed = real.wall() - started;
		// A deadline per hop would let all five hops through, at five times HOLD_MS.
		expect(outcome.ok, "the call outlived its deadline").toBe(false);
		if (!outcome.ok) expect((outcome.error as Error).name, String(outcome.error)).toBe("TimeoutError");
		expect(elapsed, "the call ended at its deadline").toBeLessThan(4 * HOLD_MS);
		expect(pathsOf(peer), "the fourth hop was the one cut off").toEqual(["/4", "/3", "/2", "/1"]);
	}, 30_000);
});
