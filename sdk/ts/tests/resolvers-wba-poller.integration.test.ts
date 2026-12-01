// The WBA key resolver's background revocation poller and the revocation anchor wrapper,
// driven by a deterministic clock and the poller's armed/cycle seams, so no test sleeps.

import { describe, expect, it } from "vitest";
// RED: the WBA face and its typed sentinels do not exist yet.
import { createWBAKeyResolver, KeyRevoked, WBA_DIRECTORY_MEDIA_TYPE, WBA_DIRECTORY_PATH } from "../resolvers/index.ts";
import { fetchRouting } from "./harness/loopback.ts";
import {
	ANCHOR_MS,
	anchoredResolver,
	HOUR_MS,
	iso,
	longJwk,
	makeKey,
	revocationJson,
	startOrigin,
	wbaFileJson,
} from "./harness/origin.ts";

// A deterministic clock: now() is a mutable instant; after(ms) resolves when
// advance() moves the clock to or past the scheduled instant. It is the port of
// the Go pollClock (func() time.Time / func(Duration) <-chan time.Time), letting
// the poller test cross a poll boundary without sleeping.
class TestClock {
	private cur: number;
	private pending: Array<{ at: number; resolve: () => void }> = [];
	constructor(startMs: number) {
		this.cur = startMs;
	}
	now = (): number => this.cur;
	after = (ms: number): Promise<void> =>
		new Promise<void>((resolve) => {
			if (ms <= 0) {
				resolve();
				return;
			}
			this.pending.push({ at: this.cur + ms, resolve });
		});
	advance(ms: number): void {
		this.cur += ms;
		const due = this.pending.filter((t) => t.at <= this.cur);
		this.pending = this.pending.filter((t) => t.at > this.cur);
		for (const t of due) t.resolve();
	}
}

// A buffered (cap-1-ish) signal bridging the resolver's OnPollArmed/OnPollCycle
// seams to the test, so it can wait for the poller to arm its timer, advance the
// clock, then wait for the refresh to complete — the port of the Go pollSignals.
function makeSignal(): { fire: () => void; wait: () => Promise<void> } {
	const buffer: true[] = [];
	const waiters: Array<() => void> = [];
	return {
		fire() {
			const w = waiters.shift();
			if (w) w();
			else buffer.push(true);
		},
		wait() {
			if (buffer.shift()) return Promise.resolve();
			return new Promise<void>((resolve) => waiters.push(resolve));
		},
	};
}

// Test 11 — the background Run poller applies a newly-published revocation
// without a directory re-fetch, driven by the deterministic clock + armed/cycle
// seams (no sleeps).
describe("createWBAKeyResolver.run poller", () => {
	it("applies a revocation published after priming, on the next poll boundary", async () => {
		const k = await makeKey();
		const origin = await startOrigin();
		origin.setWBA(wbaFileJson([longJwk(k.x)], origin.revocationURL()));
		origin.setRevocation(revocationJson(iso(ANCHOR_MS - HOUR_MS), [])); // nothing revoked yet

		const pollIntervalMs = 10_000;
		const clk = new TestClock(ANCHOR_MS);
		const armed = makeSignal();
		const cycled = makeSignal();

		const r = anchoredResolver({
			ttlMs: 100 * HOUR_MS, // never expires during the test → isolate the poller
			pollIntervalMs,
			now: clk.now,
			after: clk.after,
			onPollArmed: armed.fire,
			onPollCycle: cycled.fire,
		});

		const ac = new AbortController();
		void r.run(ac.signal);
		try {
			// Prime the directory + empty revocation snapshot.
			expect(await r.resolve(k.tp, origin.url)).toEqual(k.rawPub);

			// Publish a newer snapshot revoking the key, then cross one poll
			// boundary: wait armed → advance past interval → wait cycle.
			origin.setRevocation(revocationJson(iso(ANCHOR_MS), [k.tp]));
			await armed.wait();
			clk.advance(2 * pollIntervalMs);
			await cycled.wait();

			await expect(r.resolve(k.tp, origin.url)).rejects.toBeInstanceOf(KeyRevoked);
		} finally {
			ac.abort();
			await origin.close();
		}
	});
});

// The WBA anchor wrapper, at the two things that are local to it and that no
// resolver-level case reaches. Both are what its docstring claims and neither was
// covered: the wrapper is module-private, so it is driven here through the poll it
// guards, with a stub transport recording which URLs were actually requested.
describe("the WBA revocation anchor wrapper", () => {
	async function polled(directory: string, revocationURL: string): Promise<string[]> {
		const { fetch, seen } = fetchRouting((url) =>
			url.includes(WBA_DIRECTORY_PATH)
				? // Listing no key, the directory has nothing to sign; it still carries the
					// profile's media type.
					new Response(JSON.stringify({ keys: [], revocation_url: revocationURL }), {
						headers: { "content-type": WBA_DIRECTORY_MEDIA_TYPE },
					})
				: new Response(revocationJson("2026-01-01T00:00:00Z", [])),
		);
		const r = createWBAKeyResolver({ fetch });
		await r.resolve("unknown-thumbprint", directory).catch(() => undefined);
		// De-duplicated: the unknown-thumbprint force-refresh re-reads the directory,
		// so a polled URL legitimately appears more than once. What is under test is
		// WHICH URLs were reached, not how many times.
		return [...new Set(seen.filter((u) => !u.includes(WBA_DIRECTORY_PATH)))];
	}

	// The shared predicate reads a schemeless value as https, which is right for an
	// exchange domain and wrong for a URL a directory published. The wrapper requires
	// an absolute reference so the scheme cannot be invented on the directory's behalf.
	it("does not poll a revocation_url that names no scheme", async () => {
		expect(await polled("a.example", "a.example/rev.json")).toEqual([]);
	});

	// The regression the wrapper was introduced for: an explicit non-default port on
	// both sides must still anchor. A predicate that folded the port away on one side
	// only stopped a directory anchoring its own revocation URL, and a skipped poll
	// leaves a revoked key resolving.
	it("polls a revocation_url that spells the directory's own port out", async () => {
		expect(await polled("a.example:8443", "http://a.example:8443/rev.json")).toEqual([
			"http://a.example:8443/rev.json",
		]);
	});

	// And the guard still holds where it matters.
	it("does not poll a revocation_url on another port of the same name", async () => {
		expect(await polled("a.example:8443", "http://a.example:9443/rev.json")).toEqual([]);
	});
});
