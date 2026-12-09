// The WBA key resolver's resolve face, driven against an origin on the peer network with an injected clock.

import { describe } from "vitest";
import {
	createWBAKeyResolver,
	DirectoryUnavailable,
	DocumentNotFound,
	KeyExpired,
	KeyRevoked,
	RevocationUnevaluated,
	WBA_DIRECTORY_PATH,
	type WBAKeyResolver,
	type WBAKeyResolverOptions,
} from "../resolvers/index.ts";
import { refusalReason } from "../src/refusal.ts";
import { Answer } from "./harness/answers.ts";
import { rejection } from "./harness/client.ts";
import type { Clock } from "./harness/clocks.ts";
import { waiting } from "./harness/gate.ts";
import type { KeyPair } from "./harness/keys.ts";
import {
	ANCHOR_MS,
	activeJwk,
	expiredJwk,
	HOUR_MS,
	iso,
	longJwk,
	type Origin,
	REVOCATION_PATH,
	revocations,
	wbaDirectory,
	wbaJwk,
} from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

/** A resolver of `origin`'s peer network, reading `clock`, with `opts` on top. */
function resolverOf(origin: Origin, clock: Clock, opts: Partial<WBAKeyResolverOptions> = {}): WBAKeyResolver {
	return createWBAKeyResolver({ ca: origin.trust, now: clock.now, ...opts });
}

/** Moves `clock` two hours on, past a one-hour cache TTL. */
function expireTtl(clock: Clock): void {
	clock.advance(2 * HOUR_MS);
}

describe("createWBAKeyResolver.resolve", () => {
	// A fresh key, listed by `jwk` in the directory the origin serves.
	async function servedKey(
		origin: Origin,
		keys: (name: string) => Promise<KeyPair>,
		jwk: (x: string) => Record<string, unknown>,
	): Promise<KeyPair> {
		const k = await keys("k");
		origin.directory(wbaDirectory([k], undefined, jwk));
		return k;
	}

	// Test 1 — Active happy path.
	test("resolves an active key by thumbprint", async ({ origin, keys, clock }) => {
		const k = await servedKey(origin, keys, activeJwk);
		const r = resolverOf(origin, clock());
		expect(await r.resolve(k.thumbprint, origin.url)).toEqual(k.pub);
	});

	// Test 2 — key outside its validity window → KeyExpired.
	test("throws KeyExpired for a key outside its validity window", async ({ origin, keys, clock }) => {
		const k = await servedKey(origin, keys, expiredJwk);
		const r = resolverOf(origin, clock());
		await expect(r.resolve(k.thumbprint, origin.url)).rejects.toBeInstanceOf(KeyExpired);
	});

	// Test 3 — thumbprint absent from the directory → unknown (undefined).
	test("returns undefined for a thumbprint absent from the directory", async ({ origin, keys, clock }) => {
		await servedKey(origin, keys, activeJwk);
		const r = resolverOf(origin, clock());
		expect(await r.resolve("absent-thumbprint", origin.url)).toBeUndefined();
	});

	// Test 4 — thumbprint in the revocation snapshot → KeyRevoked.
	test("throws KeyRevoked for a revoked thumbprint", async ({ origin, keys, clock }) => {
		const k = await keys("k");
		origin.directory(wbaDirectory([k], origin.urlFor(REVOCATION_PATH)));
		origin.revocations(revocations(iso(ANCHOR_MS), [k.thumbprint]));

		const r = resolverOf(origin, clock());
		await expect(r.resolve(k.thumbprint, origin.url)).rejects.toBeInstanceOf(KeyRevoked);
	});
});

describe("createWBAKeyResolver.resolve", () => {
	// Test 5 — a key rotated in after the prime is found by a single sync refresh.
	test("self-heals: a key added after the cache prime is found on refresh", async ({ origin, keys, clock }) => {
		const k1 = await keys("k1");
		const k2 = await keys("k2");
		origin.directory(wbaDirectory([k1])); // prime: only k1

		const r = resolverOf(origin, clock(), { ttlMs: HOUR_MS });
		expect(await r.resolve(k1.thumbprint, origin.url)).toEqual(k1.pub);

		origin.directory(wbaDirectory([k1, k2])); // rotate k2 in
		// Cache still holds k1-only, so the k2 lookup must trigger a self-heal
		// re-fetch even before the TTL expires.
		expect(await r.resolve(k2.thumbprint, origin.url)).toEqual(k2.pub);
	});

	/** A key revoked as of ANCHOR_MS on the origin, and a resolver that has refused it once,
	 * whose clock reads ANCHOR_MS until expireTtl moves it two hours on. */
	async function revokedAtAnchor(origin: Origin, keys: (name: string) => Promise<KeyPair>, c: Clock) {
		const k = await keys("k");
		origin.directory(wbaDirectory([k], origin.urlFor(REVOCATION_PATH), longJwk));
		origin.revocations(revocations(iso(ANCHOR_MS), [k.thumbprint]));
		const r = resolverOf(origin, c, { ttlMs: HOUR_MS });
		await expect(r.resolve(k.thumbprint, origin.url)).rejects.toBeInstanceOf(KeyRevoked);
		return { k, r };
	}

	// Test 6 — monotonic guard: an older-as_of snapshot must NOT un-revoke.
	// Runs via Resolve + TTL-expiry (no poller).
	test("ignores a rolled-back (older as_of) revocation snapshot", async ({ origin, keys, clock }) => {
		const c = clock();
		const { k, r } = await revokedAtAnchor(origin, keys, c);
		// Publish a rolled-back (older as_of) snapshot that drops the revocation.
		origin.revocations(revocations(iso(ANCHOR_MS - HOUR_MS), []));
		expireTtl(c); // → re-fetch + revocation refresh
		await expect(r.resolve(k.thumbprint, origin.url)).rejects.toBeInstanceOf(KeyRevoked);
	});

	// Test 7 — forward progress: a strictly-newer empty snapshot DOES un-revoke.
	test("applies a strictly-newer empty snapshot and un-revokes the key", async ({ origin, keys, clock }) => {
		const c = clock();
		const { k, r } = await revokedAtAnchor(origin, keys, c);
		origin.revocations(revocations(iso(ANCHOR_MS + HOUR_MS), []));
		expireTtl(c);
		expect(await r.resolve(k.thumbprint, origin.url)).toEqual(k.pub);
	});

	// Test 8 — a far-future first as_of is clamped to now+skew so a later honest
	// snapshot still applies (first-poll integrity).
	test("clamps a far-future first as_of so later revocations still apply", async ({ origin, keys, clock }) => {
		const k = await keys("k");
		origin.directory(wbaDirectory([k], origin.urlFor(REVOCATION_PATH), longJwk));
		origin.revocations(revocations(iso(ANCHOR_MS + 10000 * HOUR_MS), []));

		const c = clock();
		const r = resolverOf(origin, c, { ttlMs: HOUR_MS });
		expect(await r.resolve(k.thumbprint, origin.url)).toEqual(k.pub); // prime

		expireTtl(c);
		origin.revocations(revocations(iso(ANCHOR_MS + 2 * HOUR_MS), [k.thumbprint]));
		await expect(r.resolve(k.thumbprint, origin.url)).rejects.toBeInstanceOf(KeyRevoked);
	});
});

describe("createWBAKeyResolver.resolve", () => {
	// Test 9 — a key dropped from the directory is unknown (undefined), NOT revoked.
	test("treats directory removal as unknown, not revocation", async ({ origin, keys, clock }) => {
		const k1 = await keys("k1");
		const k2 = await keys("k2");
		origin.directory(wbaDirectory([k1], undefined, longJwk));

		const c = clock();
		const r = resolverOf(origin, c, { ttlMs: HOUR_MS });
		expect(await r.resolve(k1.thumbprint, origin.url)).toEqual(k1.pub);

		origin.directory(wbaDirectory([k2], undefined, longJwk)); // drop k1
		expireTtl(c); // re-fetch the k1-less directory
		// Removal is fall-through (undefined), never a thrown KeyRevoked.
		expect(await r.resolve(k1.thumbprint, origin.url)).toBeUndefined();
	});

	// Test 10 — a cross-host revocation_url is skipped; the key stays valid.
	test("skips a revocation_url whose host is not anchored to the directory", async ({
		origin,
		origins,
		keys,
		clock,
	}) => {
		const k = await keys("k");
		const extra = await origins("exchange"); // evil origin that would revoke if polled
		extra.revocations(revocations(iso(ANCHOR_MS), [k.thumbprint]));

		origin.directory(wbaDirectory([k], extra.urlFor(REVOCATION_PATH))); // cross-host

		const r = resolverOf(origin, clock());
		// Not anchored → not polled → key resolves.
		expect(await r.resolve(k.thumbprint, origin.url)).toEqual(k.pub);
		expect(extra.hits(REVOCATION_PATH)).toBe(0);
	});

	// A directory that declares an anchored revocation_url whose list cannot be read leaves
	// revocation UNEVALUATED, and resolve always fails closed with RevocationUnevaluated, whose
	// token is revocation_unevaluated — DISTINCT from KeyRevoked ("evaluated, revoked"). No
	// option turns this off. A failed first read is a discovery failure, so the resolver keeps
	// nothing from it: once the list is served, the same resolver reads the directory and its
	// list again, within the directory's cache lifetime, and hands the key out.
	test("fails closed with RevocationUnevaluated while the anchored list cannot be read", async ({
		origin,
		keys,
		clock,
	}) => {
		const k = await keys("k");
		origin.directory(wbaDirectory([k], origin.urlFor(REVOCATION_PATH), longJwk)); // the list is not served: 404

		const c = clock();
		const r = resolverOf(origin, c);
		const rejects = expect(r.resolve(k.thumbprint, origin.url)).rejects;
		await rejects.toBeInstanceOf(RevocationUnevaluated);
		// Unevaluated must be distinct from revoked.
		await rejects.not.toBeInstanceOf(KeyRevoked);
		const err = await rejection(r.resolve(k.thumbprint, origin.url));
		expect(refusalReason(err)).toBe("revocation_unevaluated");

		origin.revocations(revocations(iso(ANCHOR_MS), []));
		expect(await r.resolve(k.thumbprint, origin.url)).toEqual(k.pub);
		expect(origin.hits(WBA_DIRECTORY_PATH)).toBe(3);
	});
});

describe("createWBAKeyResolver's shared directory read", () => {
	// A directory is cached only once its list has been read. A second lookup that arrives
	// while the first lookup's list read is held does not find a directory whose list is
	// unread, which it would refuse: it waits for the shared read and gets the key. Both
	// lookups share one directory read and one list read.
	test("a lookup during the first list read waits for it", async ({ origin, keys, clock }) => {
		const k = await keys("k");
		origin.directory(wbaDirectory([k], origin.urlFor(REVOCATION_PATH), longJwk));
		origin.revocations(revocations(iso(ANCHOR_MS), []));
		const gate = origin.hold(REVOCATION_PATH);
		const r = resolverOf(origin, clock());

		const first = r.resolve(k.thumbprint, origin.url);
		await gate.reached;
		const second = r.resolve(k.thumbprint, origin.url);
		expect(await waiting(second)).toBe(true);
		gate.open();

		expect(await first).toEqual(k.pub);
		expect(await second).toEqual(k.pub);
		expect([origin.hits(WBA_DIRECTORY_PATH), origin.hits(REVOCATION_PATH)]).toEqual([1, 1]);
	});
});

describe("createWBAKeyResolver.resolve", () => {
	// Test 12 — no directory (empty Signature-Agent) → unknown (undefined).
	test("returns undefined when no directory is supplied", async ({ origin, clock }) => {
		const r = resolverOf(origin, clock());
		expect(await r.resolve("any-thumbprint", "")).toBeUndefined();
		expect(origin.requests).toEqual([]);
	});

	// A malformed (non-empty, unparseable) directory ref → unknown
	// (undefined), DISTINCT from a fetch failure. Malformed cannot name a
	// directory, so it is fall-through, not a fail-closed halt.
	test("returns undefined for a malformed directory reference", async ({ origin, clock }) => {
		const r = resolverOf(origin, clock());
		expect(await r.resolve("any-thumbprint", "http://")).toBeUndefined();
		expect(origin.requests).toEqual([]);
	});

	// Test 13 — a cache hit resolves within TTL even after the origin starts 500ing.
	test("serves a cached directory within TTL even when the origin fails", async ({ origin, keys, clock }) => {
		const k = await keys("k");
		origin.directory(
			wbaDirectory([k], undefined, (x) => wbaJwk(x, iso(ANCHOR_MS - HOUR_MS), iso(ANCHOR_MS + 10 * HOUR_MS))),
		);

		const r = resolverOf(origin, clock(), { ttlMs: HOUR_MS });
		expect(await r.resolve(k.thumbprint, origin.url)).toEqual(k.pub);

		origin.directory(Answer.bytes("", 500)); // origin now fails; cached hit must still succeed
		expect(await r.resolve(k.thumbprint, origin.url)).toEqual(k.pub);
	});

	// Test 14 — a fetch/500 failure throws DirectoryUnavailable, which MUST be
	// distinct from an unknown key (undefined) so a composite fails closed.
	test("throws DirectoryUnavailable on a fetch failure, distinct from an unknown key", async ({ origin, clock }) => {
		origin.directory(Answer.bytes("", 500));

		const r = resolverOf(origin, clock());
		// Directory outage is a thrown halt, never an undefined fall-through.
		const outage = await rejection(r.resolve("any-thumbprint", origin.url), DirectoryUnavailable);
		expect(outage).not.toBeInstanceOf(DocumentNotFound);
	});

	test("throws DocumentNotFound for a directory that is not there, still a DirectoryUnavailable", async ({
		origin,
		clock,
	}) => {
		origin.directory(Answer.bytes("", 404));

		const r = resolverOf(origin, clock());
		const missing = await rejection(r.resolve("any-thumbprint", origin.url), DocumentNotFound);
		expect(missing).toBeInstanceOf(DirectoryUnavailable);
	});
});

describe("a revocation_url the directory cannot anchor names no channel", () => {
	// A directory cannot downgrade its own revocation channel: a plaintext url on its own host is not its
	// scheme, so it is never polled, and a list that is never polled is no list the key waits for.
	test("a plaintext revocation_url on the directory's own host neither blocks the key nor is read", async ({
		origin,
		keys,
		clock,
	}) => {
		const k = await keys("k");
		origin.directory(wbaDirectory([k], `http://${origin.host}${REVOCATION_PATH}`, longJwk));
		const r = resolverOf(origin, clock());

		expect(await r.resolve(k.thumbprint, origin.url)).toEqual(k.pub);
		expect(origin.hits(REVOCATION_PATH), "the plaintext list was read").toBe(0);
	});
});
