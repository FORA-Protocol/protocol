// Behavior suite for CachedOfferKeyResolver — the domain-keyed offer-signing-key cache: per-domain
// TTL cache → the domain's WBA directory, read by the resolver itself → revocation screening against
// that exchange's own list → active-key selection → not_after clamp. It IMPLEMENTS core/verifier.ts
// OfferKeyResolver (resolve(exchange) → Promise<key|undefined>), so createVerifier({ resolve })
// injects it directly.
//
// The suite ports the Go oracle's cases (sdk/go/resolvers/cachedofferkeyresolver_test.go). Where Go
// returns an error, a failed read throws the resolvers' typed error (DirectoryUnavailable,
// RevocationUnevaluated), which the Verifier turns into the rejection of that one offer; a directory
// with no active, non-revoked key resolves to undefined.
//
// Every case drives the PUBLIC resolve() surface through a counting transport the caller supplies,
// which answers the directory as a signed response, and an injected clock. No network, no real origin.
import { describe } from "vitest";
import { createVerifier, type OfferKeyResolver } from "../core/verifier.ts";
import {
	type CachedOfferKeyResolverOptions,
	createCachedOfferKeyResolver,
	DirectoryUnavailable,
	RevocationUnevaluated,
} from "../resolvers/edge.ts";
import type { FetchLike } from "../resolvers/fetch.ts";
import { WBA_DIRECTORY_PATH } from "../resolvers/index.ts";
import { refusalReason } from "../src/refusal.ts";
import { Answer } from "./harness/answers.ts";
import { rejection, signedWireOffer } from "./harness/client.ts";
import {
	expiredJwk,
	HOUR_MS,
	iso,
	REVOCATION_PATH,
	revocations,
	signedDirectoryHeaders,
	wbaDirectory,
	wbaJwk,
} from "./harness/origin.ts";
import { expect, type Keys, test } from "./harness/test.ts";

const MINUTE_MS = 60_000;
const EXCHANGE_HOST = "exchange.fora.test";
const ANCHOR = Date.UTC(2026, 4, 1, 12, 0, 0);

/** What a counting transport serves: each host's directory, and its revocation list when it has one. */
interface Served {
	directory?: Record<string, unknown>;
	list?: Record<string, unknown>;
}

/** The key named "key", served as EXCHANGE_HOST's directory through a counting transport. */
async function servedKey(keys: Keys) {
	const key = await keys("key");
	return { key, ...countingFetch({ [EXCHANGE_HOST]: { directory: wbaDirectory([key]) } }) };
}

/** A transport over a fixed per-host table that answers a directory read as a signed response
 * and a list read as JSON, 404 for anything else; counts the directory reads. */
function countingFetch(table: Record<string, Served | undefined>): { fetch: FetchLike; calls: () => number } {
	let n = 0;
	const fetch: FetchLike = async (url) => {
		const { host, pathname } = new URL(url);
		const served = table[host];
		if (pathname === WBA_DIRECTORY_PATH && served?.directory !== undefined) {
			n += 1;
			const body = JSON.stringify(served.directory);
			return Answer.bytes(body, 200, await signedDirectoryHeaders(host, body)).response();
		}
		if (pathname === REVOCATION_PATH && served?.list !== undefined) {
			return Answer.json(served.list).response();
		}
		if (pathname === WBA_DIRECTORY_PATH) n += 1;
		return Answer.bytes("", 404).response();
	};
	return { fetch, calls: () => n };
}

describe("CachedOfferKeyResolver", () => {
	test("implements the OfferKeyResolver surface core.Verifier resolves through", ({ clock }) => {
		const { fetch } = countingFetch({});
		// A structural pin: the factory's return value must satisfy OfferKeyResolver
		// so newVerifier({ resolve }) accepts it. The TS analogue of Go's
		// `var _ helpers.KeyResolver = (*CachedOfferKeyResolver)(nil)` compile-assert.
		const resolver: OfferKeyResolver = createCachedOfferKeyResolver({
			fetch,
			now: clock().now,
		});
		expect(typeof resolver.resolve).toBe("function");
	});

	test("caches within the TTL — a second resolve does not refetch", async ({ keys, clock }) => {
		const { key, fetch, calls } = await servedKey(keys);
		const resolver = createCachedOfferKeyResolver({
			fetch,
			ttlMs: MINUTE_MS,
			now: clock().now,
		});

		expect(await resolver.resolve(EXCHANGE_HOST)).toEqual(key.pub);
		// A second resolve within the TTL is a cache hit — no second fetch.
		expect(await resolver.resolve(EXCHANGE_HOST)).toEqual(key.pub);
		expect(calls()).toBe(1);
	});

	test("refetches after the TTL expires", async ({ keys, clock }) => {
		const { fetch, calls } = await servedKey(keys);
		const c = clock();
		const resolver = createCachedOfferKeyResolver({
			fetch,
			ttlMs: MINUTE_MS,
			now: c.now,
		});

		await resolver.resolve(EXCHANGE_HOST);
		// Advance past the TTL (still inside the key window): the entry is stale → refetch.
		c.advance(2 * MINUTE_MS);
		await resolver.resolve(EXCHANGE_HOST);
		expect(calls()).toBe(2);
	});
});

describe("CachedOfferKeyResolver (part 2)", () => {
	test("clamps the cache-entry expiry to not_after, not now+TTL", async ({ keys, clock }) => {
		// The key's window ends two minutes after the anchor, inside the five-minute TTL, so the
		// entry MUST expire at not_after, NOT at now+TTL — otherwise a key would keep verifying up
		// to a full TTL past its validity window.
		const key = await keys("key");
		const closing = (x: string) => wbaJwk(x, iso(ANCHOR - HOUR_MS), iso(ANCHOR + 2 * MINUTE_MS));
		const { fetch, calls } = countingFetch({ [EXCHANGE_HOST]: { directory: wbaDirectory([key], undefined, closing) } });
		const c = clock();
		const resolver = createCachedOfferKeyResolver({ fetch, now: c.now });

		expect(await resolver.resolve(EXCHANGE_HOST)).toEqual(key.pub);
		// Just before not_after: still a cache hit (no refetch).
		c.advance(MINUTE_MS);
		await resolver.resolve(EXCHANGE_HOST);
		expect(calls()).toBe(1);
		// At not_after the clamped entry expires → refetch. The key is now also outside
		// its window, so selection fails closed → undefined — proving the clamp evicted
		// at not_after rather than at now+TTL.
		c.advance(MINUTE_MS);
		expect(await resolver.resolve(EXCHANGE_HOST)).toBeUndefined();
		expect(calls()).toBe(2);
	});

	test("holds a TTL longer than five minutes to five minutes", async ({ keys, clock }) => {
		// The TTL bounds how stale a key's revocation answer can be, so an option can only
		// shorten it: a thousand hours is five minutes.
		const { fetch, calls } = await servedKey(keys);
		const c = clock();
		const resolver = createCachedOfferKeyResolver({ fetch, ttlMs: 1000 * HOUR_MS, now: c.now });

		await resolver.resolve(EXCHANGE_HOST);
		c.advance(5 * MINUTE_MS - 1);
		await resolver.resolve(EXCHANGE_HOST);
		expect(calls()).toBe(1);
		c.advance(1);
		await resolver.resolve(EXCHANGE_HOST);
		expect(calls()).toBe(2);
	});
});

describe("CachedOfferKeyResolver revocation", () => {
	const LIST_URL = `https://${EXCHANGE_HOST}${REVOCATION_PATH}`;

	test("skips a key its exchange's own list revokes and serves the next key", async ({ keys, clock }) => {
		const revoked = await keys("revoked");
		const live = await keys("live");
		const { fetch } = countingFetch({
			[EXCHANGE_HOST]: {
				directory: wbaDirectory([revoked, live], LIST_URL),
				list: revocations(iso(ANCHOR), [revoked.thumbprint]),
			},
		});

		expect(await createCachedOfferKeyResolver({ fetch, now: clock().now }).resolve(EXCHANGE_HOST)).toEqual(live.pub);
	});

	test("fails closed with revocation_unevaluated while an anchored list cannot be read", async ({ keys, clock }) => {
		const key = await keys("key");
		const { fetch } = countingFetch({
			[EXCHANGE_HOST]: { directory: wbaDirectory([key], LIST_URL) },
		});
		const err = await rejection(createCachedOfferKeyResolver({ fetch, now: clock().now }).resolve(EXCHANGE_HOST));

		expect(err).toBeInstanceOf(RevocationUnevaluated);
		expect(refusalReason(err)).toBe("revocation_unevaluated");
	});

	test("takes a list on another host for no channel: it neither blocks nor revokes", async ({ keys, clock }) => {
		// A list named anywhere else revokes nothing, even when it names the key.
		const key = await keys("key");
		const elsewhere = `https://elsewhere.fora.test${REVOCATION_PATH}`;
		const { fetch } = countingFetch({
			[EXCHANGE_HOST]: { directory: wbaDirectory([key], elsewhere) },
			"elsewhere.fora.test": { list: revocations(iso(ANCHOR), [key.thumbprint]) },
		});

		expect(await createCachedOfferKeyResolver({ fetch, now: clock().now }).resolve(EXCHANGE_HOST)).toEqual(key.pub);
	});
});

describe("CachedOfferKeyResolver (part 3)", () => {
	test("fails with DirectoryUnavailable when the directory is unresolvable", async ({ clock }) => {
		// Go propagates the fetch error: here the typed error reaches the Verifier, which rejects
		// the one offer.
		const { fetch, calls } = countingFetch({}); // EXCHANGE_HOST absent → 404
		const resolver = createCachedOfferKeyResolver({ fetch, now: clock().now });

		expect(await rejection(resolver.resolve(EXCHANGE_HOST))).toBeInstanceOf(DirectoryUnavailable);
		expect(calls()).toBe(1);
	});

	test("refuses a domain that names plaintext, before anything is dialled", async ({ clock }) => {
		const { fetch, calls } = countingFetch({});
		const err = await rejection(
			createCachedOfferKeyResolver({ fetch, now: clock().now }).resolve(`http://${EXCHANGE_HOST}`),
		);

		expect(err).toBeInstanceOf(DirectoryUnavailable);
		expect(refusalReason(err)).toBe("scheme_refused");
		expect(calls()).toBe(0);
	});

	test("returns undefined when the directory has no active key", async ({ keys, clock }) => {
		// Mirrors Go RejectsWhenNoActiveKey (ErrKeyExpired): an all-retired directory
		// yields no active key → absent (undefined), never a cached nil key.
		const key = await keys("key");
		const { fetch } = countingFetch({
			[EXCHANGE_HOST]: { directory: wbaDirectory([key], undefined, expiredJwk) },
		});
		const resolver = createCachedOfferKeyResolver({ fetch, now: clock().now });

		await expect(resolver.resolve(EXCHANGE_HOST)).resolves.toBeUndefined();
	});

	test("throws at CONSTRUCTION when fetch is missing", () => {
		// Mirrors Go PanicsWithoutFetch: a missing transport is a programmer error surfaced
		// at construction, NOT a per-resolve failure.
		expect(() => createCachedOfferKeyResolver({} as CachedOfferKeyResolverOptions)).toThrow(TypeError);
	});
});

describe("CachedOfferKeyResolver (part 4)", () => {
	test("coalesces concurrent resolves into a single fetch (TS-NATIVE single-flight)", async ({ keys, clock }) => {
		// NOT present in the Go/Python oracle — Go fetches outside the mutex, Python
		// batches in prefetch. This mirrors EndpointResolverImpl's per-host single-flight
		// (wellknown.ts) and is asserted as a TS-native property, NOT oracle parity.
		const key = await keys("key");
		const inner = countingFetch({ [EXCHANGE_HOST]: { directory: wbaDirectory([key]) } });
		let release!: () => void;
		const gate = new Promise<void>((r) => {
			release = r;
		});
		const fetch: FetchLike = async (url, init) => {
			await gate; // hold the flight open so both resolves observe it in-flight
			return inner.fetch(url, init);
		};
		const resolver = createCachedOfferKeyResolver({ fetch, now: clock().now });

		const p1 = resolver.resolve(EXCHANGE_HOST);
		const p2 = resolver.resolve(EXCHANGE_HOST);
		release();
		const [a, b] = await Promise.all([p1, p2]);
		expect(a).toEqual(key.pub);
		expect(b).toEqual(key.pub);
		expect(inner.calls()).toBe(1);
	});
});

describe("a failing read rejects one offer, not the batch", () => {
	// core.Verifier awaits resolve() inside a try: a read that throws rejects that offer, with the
	// resolver's message in its reason, and the rest of the batch is still sorted.
	test("an unreachable exchange's offer is rejected and the verified offer beside it is not lost", async ({
		keys,
		clock,
	}) => {
		const key = await keys("key");
		const { fetch } = countingFetch({ [EXCHANGE_HOST]: { directory: wbaDirectory([key]) } });
		const resolver = createCachedOfferKeyResolver({ fetch, now: clock().now });
		const verifier = createVerifier({ resolve: (exchange) => resolver.resolve(exchange), now: clock().now });

		const good = await signedWireOffer(key.private, "good", EXCHANGE_HOST);
		const lost = await signedWireOffer(key.private, "lost", "down.fora.test");
		const sorted = await verifier.sort([lost, good]);

		expect(sorted.verified.map((v) => (v.offer as { offer_id: string }).offer_id)).toEqual(["good"]);
		expect(sorted.rejected.map((r) => r.reason)).toEqual([expect.stringContaining("down.fora.test")]);
	});
});
