// The WBA key resolver's resolve face, driven against a real loopback origin with an injected clock.

import { afterEach, describe, expect, it } from "vitest";
// RED: the WBA face and its typed sentinels do not exist yet.
import {
	DirectoryUnavailable,
	DocumentNotFound,
	KeyExpired,
	KeyRevoked,
	RevocationUnevaluated,
	type WBAKeyResolver,
} from "../resolvers/index.ts";
import { rejection } from "./harness/client.ts";
import {
	ANCHOR_MS,
	activeJwk,
	anchoredResolver,
	expiredJwk,
	HOUR_MS,
	iso,
	longJwk,
	makeKey,
	type Origin,
	revocationJson,
	startOrigin,
	type TestKey,
	wbaFileJson,
	wbaJwk,
} from "./harness/origin.ts";

// An anchoredResolver with a one-hour cache TTL whose clock starts at ANCHOR_MS, and the
// step that moves that clock two hours on, past the TTL.
function hourResolverAtAnchor(): { r: WBAKeyResolver; expireTtl: () => void } {
	let now = ANCHOR_MS;
	const r = anchoredResolver({ ttlMs: HOUR_MS, now: () => now });
	const expireTtl = () => {
		now = ANCHOR_MS + 2 * HOUR_MS;
	};
	return { r, expireTtl };
}

describe("createWBAKeyResolver.resolve", () => {
	let origin: Origin | undefined;
	let extra: Origin | undefined;
	afterEach(async () => {
		await origin?.close();
		await extra?.close();
		extra = undefined;
	});

	// A fresh key, listed by `jwk` in the directory a new origin serves, and that origin's URL.
	async function servedKey(jwk: (x: string) => Record<string, unknown>): Promise<{ k: TestKey; url: string }> {
		const k = await makeKey();
		origin = await startOrigin();
		origin.setWBA(wbaFileJson([jwk(k.x)]));
		return { k, url: origin.url };
	}

	// Test 1 — Active happy path.
	it("resolves an active key by thumbprint", async () => {
		const { k, url } = await servedKey(activeJwk);
		const r = anchoredResolver();
		expect(await r.resolve(k.tp, url)).toEqual(k.rawPub);
	});

	// Test 2 — key outside its validity window → KeyExpired.
	it("throws KeyExpired for a key outside its validity window", async () => {
		const { k, url } = await servedKey(expiredJwk);
		const r = anchoredResolver();
		await expect(r.resolve(k.tp, url)).rejects.toBeInstanceOf(KeyExpired);
	});

	// Test 3 — thumbprint absent from the directory → unknown (undefined).
	it("returns undefined for a thumbprint absent from the directory", async () => {
		const { url } = await servedKey(activeJwk);
		const r = anchoredResolver();
		expect(await r.resolve("absent-thumbprint", url)).toBeUndefined();
	});

	// Test 4 — thumbprint in the revocation snapshot → KeyRevoked.
	it("throws KeyRevoked for a revoked thumbprint", async () => {
		const k = await makeKey();
		origin = await startOrigin();
		origin.setWBA(wbaFileJson([activeJwk(k.x)], origin.revocationURL()));
		origin.setRevocation(revocationJson(iso(ANCHOR_MS), [k.tp]));

		const r = anchoredResolver();
		await expect(r.resolve(k.tp, origin.url)).rejects.toBeInstanceOf(KeyRevoked);
	});

	// Test 5 — a key rotated in after the prime is found by a single sync refresh.
	it("self-heals: a key added after the cache prime is found on refresh", async () => {
		const k1 = await makeKey();
		const k2 = await makeKey();
		origin = await startOrigin();
		origin.setWBA(wbaFileJson([activeJwk(k1.x)])); // prime: only k1

		const r = anchoredResolver({ ttlMs: HOUR_MS });
		expect(await r.resolve(k1.tp, origin.url)).toEqual(k1.rawPub);

		origin.setWBA(wbaFileJson([activeJwk(k1.x), activeJwk(k2.x)])); // rotate k2 in
		// Cache still holds k1-only, so the k2 lookup must trigger a self-heal
		// re-fetch even before the TTL expires.
		expect(await r.resolve(k2.tp, origin.url)).toEqual(k2.rawPub);
	});

	/** A key revoked as of ANCHOR_MS on a fresh origin, and a resolver that has refused it
	 * once, whose clock reads ANCHOR_MS until expireTtl moves it two hours on. */
	async function revokedAtAnchor() {
		const k = await makeKey();
		const served = await startOrigin();
		origin = served;
		served.setWBA(wbaFileJson([longJwk(k.x)], served.revocationURL()));
		served.setRevocation(revocationJson(iso(ANCHOR_MS), [k.tp]));
		const { r, expireTtl } = hourResolverAtAnchor();
		await expect(r.resolve(k.tp, served.url)).rejects.toBeInstanceOf(KeyRevoked);
		return { k, r, served, expireTtl };
	}

	// Test 6 — monotonic guard: an older-as_of snapshot must NOT un-revoke.
	// Runs via Resolve + TTL-expiry (no poller).
	it("ignores a rolled-back (older as_of) revocation snapshot", async () => {
		const { k, r, served, expireTtl } = await revokedAtAnchor();
		// Publish a rolled-back (older as_of) snapshot that drops the revocation.
		served.setRevocation(revocationJson(iso(ANCHOR_MS - HOUR_MS), []));
		expireTtl(); // → re-fetch + revocation refresh
		await expect(r.resolve(k.tp, served.url)).rejects.toBeInstanceOf(KeyRevoked);
	});

	// Test 7 — forward progress: a strictly-newer empty snapshot DOES un-revoke.
	it("applies a strictly-newer empty snapshot and un-revokes the key", async () => {
		const { k, r, served, expireTtl } = await revokedAtAnchor();
		served.setRevocation(revocationJson(iso(ANCHOR_MS + HOUR_MS), []));
		expireTtl();
		expect(await r.resolve(k.tp, served.url)).toEqual(k.rawPub);
	});

	// Test 8 — a far-future first as_of is clamped to now+skew so a later honest
	// snapshot still applies (first-poll integrity).
	it("clamps a far-future first as_of so later revocations still apply", async () => {
		const k = await makeKey();
		origin = await startOrigin();
		origin.setWBA(wbaFileJson([longJwk(k.x)], origin.revocationURL()));
		origin.setRevocation(revocationJson(iso(ANCHOR_MS + 10000 * HOUR_MS), []));

		const { r, expireTtl } = hourResolverAtAnchor();
		expect(await r.resolve(k.tp, origin.url)).toEqual(k.rawPub); // prime

		expireTtl();
		origin.setRevocation(revocationJson(iso(ANCHOR_MS + 2 * HOUR_MS), [k.tp]));
		await expect(r.resolve(k.tp, origin.url)).rejects.toBeInstanceOf(KeyRevoked);
	});

	// Test 9 — a key dropped from the directory is unknown (undefined), NOT revoked.
	it("treats directory removal as unknown, not revocation", async () => {
		const k1 = await makeKey();
		const k2 = await makeKey();
		origin = await startOrigin();
		origin.setWBA(wbaFileJson([longJwk(k1.x)]));

		const { r, expireTtl } = hourResolverAtAnchor();
		expect(await r.resolve(k1.tp, origin.url)).toEqual(k1.rawPub);

		origin.setWBA(wbaFileJson([longJwk(k2.x)])); // drop k1
		expireTtl(); // re-fetch the k1-less directory
		// Removal is fall-through (undefined), never a thrown KeyRevoked.
		expect(await r.resolve(k1.tp, origin.url)).toBeUndefined();
	});

	// Test 10 — a cross-host revocation_url is skipped; the key stays valid.
	it("skips a revocation_url whose host is not anchored to the directory", async () => {
		const k = await makeKey();
		extra = await startOrigin(); // evil origin that would revoke if polled
		extra.setRevocation(revocationJson(iso(ANCHOR_MS), [k.tp]));

		origin = await startOrigin();
		origin.setWBA(wbaFileJson([activeJwk(k.x)], extra.revocationURL())); // cross-host

		const r = anchoredResolver();
		// Not anchored → not polled → key resolves.
		expect(await r.resolve(k.tp, origin.url)).toEqual(k.rawPub);
	});

	// M-6 — a directory that declares a revocation_url whose snapshot never lands
	// (here: cross-host, so the poll is refused) leaves revocation UNEVALUATED. The
	// default best-effort mode still resolves the key; requireRevocation makes
	// resolve fail closed with RevocationUnevaluated — DISTINCT from KeyRevoked
	// ("evaluated, revoked").
	it("fails closed with RevocationUnevaluated when requireRevocation and the snapshot never landed", async () => {
		const k = await makeKey();
		extra = await startOrigin(); // a revocation host the resolver must not follow
		extra.setRevocation(revocationJson(iso(ANCHOR_MS), [k.tp]));

		origin = await startOrigin();
		// Declares a revocation_url, but cross-host → never anchored → no snapshot.
		origin.setWBA(wbaFileJson([activeJwk(k.x)], extra.revocationURL()));

		// Default (best-effort): resolves despite the unevaluated revocation channel.
		const best = anchoredResolver();
		expect(await best.resolve(k.tp, origin.url)).toEqual(k.rawPub);

		// requireRevocation: fail closed — revocation_url declared, no snapshot.
		const strict = anchoredResolver({ requireRevocation: true });
		const rejects = expect(strict.resolve(k.tp, origin.url)).rejects;
		await rejects.toBeInstanceOf(RevocationUnevaluated);
		// Unevaluated must be distinct from revoked.
		await rejects.not.toBeInstanceOf(KeyRevoked);
	});

	// Test 12 — no directory (empty Signature-Agent) → unknown (undefined).
	it("returns undefined when no directory is supplied", async () => {
		const r = anchoredResolver();
		expect(await r.resolve("any-thumbprint", "")).toBeUndefined();
	});

	// A malformed (non-empty, unparseable) directory ref → unknown
	// (undefined), DISTINCT from a fetch failure. Malformed cannot name a
	// directory, so it is fall-through, not a fail-closed halt.
	it("returns undefined for a malformed directory reference", async () => {
		const r = anchoredResolver();
		expect(await r.resolve("any-thumbprint", "http://")).toBeUndefined();
	});

	// Test 13 — a cache hit resolves within TTL even after the origin starts 500ing.
	it("serves a cached directory within TTL even when the origin fails", async () => {
		const k = await makeKey();
		origin = await startOrigin();
		origin.setWBA(wbaFileJson([wbaJwk(k.x, iso(ANCHOR_MS - HOUR_MS), iso(ANCHOR_MS + 10 * HOUR_MS))]));

		const r = anchoredResolver({ ttlMs: HOUR_MS });
		expect(await r.resolve(k.tp, origin.url)).toEqual(k.rawPub);

		origin.setWBAStatus(500); // origin now fails; cached hit must still succeed
		expect(await r.resolve(k.tp, origin.url)).toEqual(k.rawPub);
	});

	// Test 14 — a fetch/500 failure throws DirectoryUnavailable, which MUST be
	// distinct from an unknown key (undefined) so a composite fails closed.
	it("throws DirectoryUnavailable on a fetch failure, distinct from an unknown key", async () => {
		origin = await startOrigin();
		origin.setWBAStatus(500);

		const r = anchoredResolver();
		// Directory outage is a thrown halt, never an undefined fall-through.
		const outage = await rejection(r.resolve("any-thumbprint", origin.url), DirectoryUnavailable);
		expect(outage).not.toBeInstanceOf(DocumentNotFound);
	});

	it("throws DocumentNotFound for a directory that is not there, still a DirectoryUnavailable", async () => {
		origin = await startOrigin();
		origin.setWBAStatus(404);

		const r = anchoredResolver();
		const missing = await rejection(r.resolve("any-thumbprint", origin.url), DocumentNotFound);
		expect(missing).toBeInstanceOf(DirectoryUnavailable);
	});
});
