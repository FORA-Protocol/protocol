// The WBA key resolver's background revocation poller and the revocation anchor wrapper,
// driven by a deterministic clock and its timer source (`after`), so no test sleeps.

import { describe } from "vitest";
// RED: the WBA face and its typed sentinels do not exist yet.
import { createWBAKeyResolver, KeyRevoked, WBA_DIRECTORY_PATH } from "../resolvers/index.ts";
import { Answer } from "./harness/answers.ts";
import { signal } from "./harness/clocks.ts";
import {
	ANCHOR_MS,
	HOUR_MS,
	iso,
	longJwk,
	type Origin,
	REVOCATION_PATH,
	revocations,
	wbaDirectory,
} from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

// Test 11 — the background Run poller applies a newly-published revocation
// without a directory re-fetch, driven by the deterministic clock and its timer: the poller
// arms the next tick by calling `after`, after the previous refresh completed, so a call to
// `after` is "armed" and the next call is "the cycle is done" (no sleeps).
describe("createWBAKeyResolver.run poller", () => {
	test("applies a revocation published after priming, on the next poll boundary", async ({ keys, origin, clock }) => {
		const k = await keys("k");
		origin.directory(wbaDirectory([k], origin.urlFor(REVOCATION_PATH), longJwk));
		origin.revocations(revocations(iso(ANCHOR_MS - HOUR_MS), [])); // nothing revoked yet

		const pollIntervalMs = 10_000;
		const clk = clock();
		const arms = signal();

		const r = createWBAKeyResolver({
			ca: origin.trust,
			ttlMs: 100 * HOUR_MS, // never expires during the test → isolate the poller
			pollIntervalMs,
			now: clk.now,
			after: (ms) => {
				arms.fire();
				return clk.after(ms);
			},
		});

		const ac = new AbortController();
		void r.run(ac.signal);
		try {
			// Prime the directory + empty revocation snapshot.
			expect(await r.resolve(k.thumbprint, origin.url)).toEqual(k.pub);

			// Publish a newer snapshot revoking the key, then cross one poll
			// boundary: wait for the first timer → advance past interval → wait for the next.
			origin.revocations(revocations(iso(ANCHOR_MS), [k.thumbprint]));
			await arms.wait();
			clk.advance(2 * pollIntervalMs);
			await arms.wait();

			await expect(r.resolve(k.thumbprint, origin.url)).rejects.toBeInstanceOf(KeyRevoked);
		} finally {
			ac.abort();
		}
	});
});

// The WBA anchor wrapper, at the two things that are local to it and that no
// resolver-level case reaches. Both are what its docstring claims and neither was
// covered: the wrapper is module-private, so it is driven here through the poll it
// guards, with the origin recording which URLs were actually requested.
describe("the WBA revocation anchor wrapper", () => {
	/** The paths the resolver requested of `origin` apart from the directory, once each, after
	 * it read a directory at `directory` that names `revocationURL`. */
	async function polled(origin: Origin, directory: string, revocationURL: string): Promise<string[]> {
		// Listing no key, the directory has nothing to sign; it still carries the
		// profile's media type.
		origin.directory({ keys: [], revocation_url: revocationURL });
		const r = createWBAKeyResolver({ ca: origin.trust });
		await r.resolve("unknown-thumbprint", directory).catch(() => undefined);
		// De-duplicated: the unknown-thumbprint force-refresh re-reads the directory,
		// so a polled URL legitimately appears more than once. What is under test is
		// WHICH URLs were reached, not how many times.
		expect(origin.hits(WBA_DIRECTORY_PATH), "the directory was read").toBeGreaterThan(0);
		return [...new Set(origin.requests.map((req) => req.path).filter((p) => p !== WBA_DIRECTORY_PATH))];
	}

	// The shared predicate reads a schemeless value as https, which is right for an
	// exchange domain and wrong for a URL a directory published. The wrapper requires
	// an absolute reference so the scheme cannot be invented on the directory's behalf.
	test("does not poll a revocation_url that names no scheme", async ({ origin }) => {
		origin.route("/rev.json", Answer.json(revocations("2026-01-01T00:00:00Z", [])));
		expect(await polled(origin, origin.host, `${origin.host}/rev.json`)).toEqual([]);
	});

	// The regression the wrapper was introduced for: an explicit non-default port on
	// both sides must still anchor. A predicate that folded the port away on one side
	// only stopped a directory anchoring its own revocation URL, and a skipped poll
	// leaves a revoked key resolving.
	test("polls a revocation_url that spells the directory's own port out", async ({ origin }) => {
		origin.route("/rev.json", Answer.json(revocations("2026-01-01T00:00:00Z", [])));
		expect(await polled(origin, origin.host, `https://${origin.host}/rev.json`)).toEqual(["/rev.json"]);
	});

	// A directory cannot downgrade its own revocation channel: a plaintext url on its own host
	// is not the directory's scheme, so it names no channel and is never requested, not even
	// through the user's own fetch, which is handed every URL the resolver asks for.
	test("does not poll a plaintext revocation_url on the directory's own host", async ({ origin, ownClient }) => {
		const revocationURL = `http://${origin.host}/rev.json`;
		origin.directory({ keys: [], revocation_url: revocationURL });
		const own = ownClient(origin);
		const asked: string[] = [];
		const r = createWBAKeyResolver({
			fetch: (url, init) => {
				asked.push(url);
				return own.fetch(url, init);
			},
		});
		await r.resolve("unknown-thumbprint", origin.host).catch(() => undefined);
		expect(
			asked.some((url) => url.includes(WBA_DIRECTORY_PATH)),
			"the directory was read",
		).toBe(true);
		expect(asked.filter((url) => !url.includes(WBA_DIRECTORY_PATH))).toEqual([]);
	});

	// And the guard still holds where it matters.
	test("does not poll a revocation_url on another port of the same name", async ({ origin, origins }) => {
		const other = await origins("publisher");
		other.route("/rev.json", Answer.json(revocations("2026-01-01T00:00:00Z", [])));
		expect(other.host).not.toBe(origin.host);
		expect(other.name).toBe(origin.name);
		expect(await polled(origin, origin.host, `https://${other.host}/rev.json`)).toEqual([]);
		expect(other.requests).toEqual([]);
	});
});
