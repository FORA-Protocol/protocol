// Anti-amplification parity (TS port of the Go
// wbakeyresolver_debounce_test.go). The unknown-thumbprint force-refresh is
// throttled to one directory fetch per debounce window per host, and a
// concurrent burst coalesces to one in-flight fetch. Because the resolver runs
// BEFORE the ed25519 check and the fetch host is the caller-supplied
// Signature-Agent, an unauthenticated caller must not drive N outbound GETs with
// N unknown-thumbprint requests.
//
// The SAME behavioral bound as go/python: a fetch-COUNTING origin + an injected
// clock assert a burst of N unknown lookups → 1 fetch (independent of N); the
// window resumes after syncDebounceMs; a concurrent burst → 1 fetch.
import { describe } from "vitest";
import { createWBAKeyResolver, WBA_DIRECTORY_PATH } from "../resolvers/index.ts";
import { HOUR_MS, longJwk, wbaDirectory } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

describe("createWBAKeyResolver unknown-thumbprint debounce", () => {
	// A burst of N unknown lookups for one host forces exactly ONE directory
	// fetch (independent of N); a lookup after the debounce window fetches again.
	test("bounds a burst of unknown lookups to one fetch and resumes after the window", async ({
		keys,
		origin,
		clock,
	}) => {
		const known = await keys("known");
		origin.directory(wbaDirectory([known], undefined, longJwk));

		const c = clock();
		const r = createWBAKeyResolver({ ca: origin.trust, ttlMs: HOUR_MS, syncDebounceMs: 5_000, now: c.now });

		// Prime the directory cache with the known key (no force-refresh), then
		// measure only the forced fetches the burst triggers.
		expect(await r.resolve(known.thumbprint, origin.url)).toEqual(known.pub);
		const primed = origin.hits(WBA_DIRECTORY_PATH);

		const burst = 50;
		for (let i = 0; i < burst; i++) {
			expect(await r.resolve(`unknown-thumbprint-${i}`, origin.url)).toBeUndefined();
		}
		expect(origin.hits(WBA_DIRECTORY_PATH) - primed).toBe(1);

		// Advance past the debounce window (still within TTL): one more forced fetch.
		c.advance(6_000);
		expect(await r.resolve("unknown-after-window", origin.url)).toBeUndefined();
		expect(origin.hits(WBA_DIRECTORY_PATH) - primed).toBe(2);
	});

	// A concurrent burst of cold resolves for one host coalesces to a single
	// outbound GET — the in-flight table (singleflight) shares one fetch.
	test("coalesces a concurrent cold burst to one fetch", async ({ keys, origin, clock }) => {
		const known = await keys("known");
		origin.directory(wbaDirectory([known], undefined, longJwk));

		const r = createWBAKeyResolver({ ca: origin.trust, ttlMs: HOUR_MS, now: clock().now });

		const burst = 12;
		const results = await Promise.all(Array.from({ length: burst }, () => r.resolve(known.thumbprint, origin.url)));
		for (const got of results) expect(got).toEqual(known.pub);
		expect(origin.hits(WBA_DIRECTORY_PATH)).toBe(1);
	});
});

describe("createWBAKeyResolver inside the debounce window", () => {
	// The directory rotates to a key the cached copy does not list. The first lookup for it
	// refetches the directory. A second lookup for it, inside the debounce window while that
	// refetch is held, starts no fetch of its own: it waits for the refetch and gets the new
	// key, where answering from the old copy would report it unknown.
	test("lookups during a rotation both get the new key", async ({ keys, origin, clock }) => {
		const [old, rotated] = [await keys("old"), await keys("rotated")];
		origin.directory(wbaDirectory([old], undefined, longJwk));
		const r = createWBAKeyResolver({ ca: origin.trust, ttlMs: HOUR_MS, now: clock().now });
		expect(await r.resolve(old.thumbprint, origin.url)).toEqual(old.pub);
		origin.directory(wbaDirectory([rotated], undefined, longJwk));
		const gate = origin.hold(WBA_DIRECTORY_PATH);

		const got = await gate.callTwice(() => r.resolve(rotated.thumbprint, origin.url));
		expect(got).toEqual([rotated.pub, rotated.pub]);
		expect(origin.hits(WBA_DIRECTORY_PATH)).toBe(2);
	});
});
