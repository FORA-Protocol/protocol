// Integration suite for the STATIC, WELL-KNOWN-KEY, and WELL-KNOWN-ENDPOINT resolver
// faces — mirroring sdk/go/helpers keyresolver_test.go + endpointresolver_test.go 1:1,
// plus the skip-not-fail JWKS matrix.
//
// These are IO-bound faces, so every case reads from an origin on the peer network
// through the face's own default transport, trusting the run's test CA through `ca`, and
// asserts the resolved key/endpoint back out. Only the clock is injected.
import { describe } from "vitest";
import {
	createStaticKeyResolver,
	createWellKnownEndpointResolver,
	createWellKnownKeyResolver,
	DirectoryUnavailable,
	EndpointRefused,
	ManifestVersionRefused,
	NoEndpoint,
} from "../resolvers/index.ts";
import { WellKnownPath } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import type { KeyPair } from "./harness/keys.ts";
import {
	ed25519Jwk,
	HOUR_MS,
	JWKS_PATH,
	jwks,
	jwksEntry,
	MANIFEST_HEADERS,
	manifest,
	type Origin,
} from "./harness/origin.ts";
import { expect, type Keys, test } from "./harness/test.ts";

describe("createStaticKeyResolver", () => {
	test("resolves a seeded key and returns undefined for an unknown keyid", async ({ keys }) => {
		const a = await keys("a");
		const b = await keys("b");
		const r = createStaticKeyResolver({ "a.v1": a.pub });

		expect(await r.resolve("a.v1")).toEqual(a.pub);
		// A plain unknown key is undefined (NOT a thrown typed error).
		expect(await r.resolve("missing")).toBeUndefined();

		r.put("b.v1", b.pub);
		expect(await r.resolve("b.v1")).toEqual(b.pub);
	});
});

/** The key `ex.v1` of the origin's JWKS document: the key named "k". */
async function serveKey(keys: Keys, origin: Origin): Promise<KeyPair> {
	const k = await keys("k");
	origin.jwks(jwks([jwksEntry("ex.v1", String(k.jwk.x))]));
	return k;
}

describe("createWellKnownKeyResolver", () => {
	test("fetches on a cache miss, then serves the second resolve from cache", async ({ keys, origin }) => {
		const k = await serveKey(keys, origin);

		const r = createWellKnownKeyResolver(origin.urlFor(JWKS_PATH), { ttlMs: HOUR_MS, ca: origin.trust });
		expect(await r.resolve("ex.v1")).toEqual(k.pub);
		// Cached: no second fetch.
		expect(await r.resolve("ex.v1")).toEqual(k.pub);
		expect(origin.hits(JWKS_PATH)).toBe(1);
		// Unknown kid within the cache is undefined and does not refetch.
		expect(await r.resolve("nope")).toBeUndefined();
		expect(origin.hits(JWKS_PATH)).toBe(1);
	});

	test("refetches after the TTL expires", async ({ keys, origin, clock }) => {
		const k = await keys("k");
		origin.jwks(jwks([jwksEntry("ex.v1", String(k.jwk.x))]));

		const c = clock();
		const r = createWellKnownKeyResolver(origin.urlFor(JWKS_PATH), { ttlMs: 60_000, now: c.now, ca: origin.trust });
		expect(await r.resolve("ex.v1")).toEqual(k.pub);
		c.advance(2 * 60_000); // expire the cache
		expect(await r.resolve("ex.v1")).toEqual(k.pub);
		expect(origin.hits(JWKS_PATH)).toBe(2);
	});

	test("throws DirectoryUnavailable on a non-200 fetch, DISTINCT from an unknown key", async ({ origin }) => {
		origin.jwks(Answer.bytes("", 500));

		const r = createWellKnownKeyResolver(origin.urlFor(JWKS_PATH), { ttlMs: HOUR_MS, ca: origin.trust });
		// The taxonomy the composite depends on: an outage is a thrown
		// DirectoryUnavailable (fail-closed halt), never a silent undefined that
		// a composite would treat as "unknown key, fall through".
		await expect(r.resolve("ex.v1")).rejects.toBeInstanceOf(DirectoryUnavailable);
	});
});

describe("createWellKnownKeyResolver (part 2)", () => {
	test("coalesces a concurrent burst of cold resolves into a single JWKS fetch", async ({ keys, origin, clock }) => {
		// Single-flight parity (Core Invariant: same shape in Go/Python/TS). The
		// resolver's `inflight` guard collapses a concurrent burst of cold resolves
		// into ONE upstream fetch. Every resolve is started before any is awaited, so
		// each observes the leader's in-flight refresh and coalesces onto it — mirrors
		// the WBA + offer-cache single-flight assertions. RED if single-flight
		// regresses: a burst of N cold resolves would drive N JWKS fetches.
		const k = await serveKey(keys, origin);

		const r = createWellKnownKeyResolver(origin.urlFor(JWKS_PATH), {
			ttlMs: HOUR_MS,
			now: clock().now,
			ca: origin.trust,
		});

		const burst = 12;
		const results = await Promise.all(Array.from({ length: burst }, () => r.resolve("ex.v1")));
		for (const got of results) expect(got).toEqual(k.pub);
		expect(origin.hits(JWKS_PATH)).toBe(1);
	});

	test("is not gated on a manifest version", async ({ keys, origin }) => {
		// The manifest version gate belongs to the two MANIFEST faces, and this is
		// not one of them. A key document is a plain JWK Set: it carries no
		// WellKnownManifest.ver, and one that happens to carry a `ver` those faces
		// would refuse still resolves keys. Pins that decision — gating the key face
		// fails here.
		const k = await keys("k");
		for (const verMember of ["", '"ver":"2.0",', '"ver":1,']) {
			origin.jwks(Answer.bytes(`{${verMember}"keys":[${JSON.stringify(jwksEntry("ex.v1", String(k.jwk.x)))}]}`));
			const r = createWellKnownKeyResolver(origin.urlFor(JWKS_PATH), { ttlMs: HOUR_MS, ca: origin.trust });
			expect(await r.resolve("ex.v1"), verMember).toEqual(k.pub);
		}
	});
});

describe("createWellKnownKeyResolver (part 3)", () => {
	test("skips malformed JWKS entries (missing kid / non-Ed25519 / bad-length x) and resolves survivors", async ({
		keys,
		origin,
	}) => {
		const good = await keys("good");
		const nonEd = await keys("non-ed");
		const noKid = await keys("no-kid");
		origin.jwks(
			jwks([
				ed25519Jwk(String(noKid.jwk.x)), // missing kid → skipped
				{ ...jwksEntry("rsa.v1", String(nonEd.jwk.x)), kty: "RSA" }, // non-Ed25519 kty → skipped
				jwksEntry("short.v1", "AAAA"), // wrong-length x (not 32 bytes) → skipped
				jwksEntry("good.v1", String(good.jwk.x)), // valid survivor
			]),
		);

		const r = createWellKnownKeyResolver(origin.urlFor(JWKS_PATH), { ttlMs: HOUR_MS, ca: origin.trust });
		expect(await r.resolve("good.v1")).toEqual(good.pub);
		// The skipped entries are unknown (undefined), NOT a thrown parse failure.
		expect(await r.resolve("rsa.v1")).toBeUndefined();
		expect(await r.resolve("short.v1")).toBeUndefined();
	});
});

describe("createWellKnownEndpointResolver", () => {
	// Every endpoint in this file is LATE-BOUND to the origin that serves it: an
	// Exchange advertises ITSELF, so the value is not known until its server has an
	// address. That is not test bookkeeping — it is the endpoint rule. An endpoint
	// on any other host is one the resolver refuses to hand back, so a fixed
	// exchange.example string served from another peer would exercise the
	// refusal path rather than the behaviour each of these tests is about.
	test("resolves each host to its OWN endpoint (per-host cache isolation)", async ({ origins }) => {
		const a = await origins("publisher");
		const b = await origins("exchange");
		const epA = `https://${a.host}/fora.v1.ExchangeService`;
		const epB = `https://${b.host}/fora.v1.ExchangeService`;
		a.manifest(manifest(epA));
		b.manifest(manifest(epB));
		const r = createWellKnownEndpointResolver({ ttlMs: HOUR_MS, ca: a.trust });
		expect(await r.resolveEndpoint(a.host)).toBe(epA);
		expect(await r.resolveEndpoint(b.host)).toBe(epB);
		// Re-resolving A must never return B's endpoint — the cache is keyed
		// per host and B did not clobber A.
		expect(await r.resolveEndpoint(a.host)).toBe(epA);
	});

	test("serves the second resolve for the same host from cache", async ({ origin }) => {
		const ep = `https://${origin.host}/fora.v1.ExchangeService`;
		origin.manifest(manifest(ep));
		const r = createWellKnownEndpointResolver({ ttlMs: HOUR_MS, ca: origin.trust });
		expect(await r.resolveEndpoint(origin.host)).toBe(ep);
		expect(await r.resolveEndpoint(origin.host)).toBe(ep);
		expect(origin.hits(WellKnownPath)).toBe(1);
	});

	test("refetches after the TTL expires", async ({ origin, clock }) => {
		const ep = `https://${origin.host}/fora.v1.ExchangeService`;
		origin.manifest(manifest(ep));
		const c = clock();
		const r = createWellKnownEndpointResolver({ ttlMs: 60_000, ca: origin.trust, now: c.now });
		expect(await r.resolveEndpoint(origin.host)).toBe(ep);
		c.advance(2 * 60_000);
		expect(await r.resolveEndpoint(origin.host)).toBe(ep);
		expect(origin.hits(WellKnownPath)).toBe(2);
	});

	test("throws DirectoryUnavailable on a non-200 manifest response", async ({ origin }) => {
		origin.manifest(Answer.bytes("", 503));
		const r = createWellKnownEndpointResolver({ ca: origin.trust });
		await expect(r.resolveEndpoint(origin.host)).rejects.toBeInstanceOf(DirectoryUnavailable);
	});

	test("throws DirectoryUnavailable on a malformed manifest body", async ({ origin }) => {
		origin.manifest(Answer.bytes("{not json", 200, MANIFEST_HEADERS));
		const r = createWellKnownEndpointResolver({ ca: origin.trust });
		await expect(r.resolveEndpoint(origin.host)).rejects.toBeInstanceOf(DirectoryUnavailable);
	});
});

describe("createWellKnownEndpointResolver (part 2)", () => {
	test("refuses a non-string ver as a verdict, not a decode failure", async ({ origin }) => {
		// A `ver` that is not a JSON string is refused as absent — a VERDICT, the
		// answer Go and Python give — not a DirectoryUnavailable the client would retry.
		const ep = `https://${origin.host}/fora.v1.ExchangeService`;
		const r = createWellKnownEndpointResolver({ ca: origin.trust });
		for (const ver of ["1", "null", '{"major":1}']) {
			origin.manifest(Answer.bytes(`{"ver":${ver},"role":"ROLE_EXCHANGE","endpoint":"${ep}"}`, 200, MANIFEST_HEADERS));
			await expect(r.resolveEndpoint(origin.host), ver).rejects.toBeInstanceOf(ManifestVersionRefused);
		}
	});

	test("throws NoEndpoint when a valid manifest omits the endpoint field", async ({ origin }) => {
		origin.manifest(manifest(undefined)); // valid manifest, no endpoint
		const r = createWellKnownEndpointResolver({ ca: origin.trust });
		// NoEndpoint must be DISTINCT from DirectoryUnavailable: the manifest
		// was reachable and decoded, it simply advertises no endpoint.
		await expect(r.resolveEndpoint(origin.host)).rejects.toBeInstanceOf(NoEndpoint);
		expect(origin.hits(WellKnownPath)).toBe(1);
	});

	// The WIRING half of the endpoint rule. Which endpoints the rule refuses is
	// settled by the shared vectors (host-rule.parity.test.ts and
	// endpoint-vet.parity.test.ts); what these cases pin is that the resolver
	// actually asks — before it hands anything back, and before it caches.
	test("refuses an endpoint on a host unrelated to the one that served the manifest", async ({ origin }) => {
		origin.manifest(manifest("https://cdn.other.example/fora.v1.ExchangeService"));
		const r = createWellKnownEndpointResolver({ ttlMs: HOUR_MS, ca: origin.trust });
		// A VERDICT, not a transport failure: the Exchange answered and the answer
		// is unusable, so a caller classifying retryability reads this as final.
		await expect(r.resolveEndpoint(origin.host)).rejects.toBeInstanceOf(EndpointRefused);
	});

	test("refuses an endpoint carrying credentials, with or without a scheme", async ({ origin }) => {
		const r = createWellKnownEndpointResolver({ ca: origin.trust });
		for (const ep of [
			`https://user:pass@${origin.host}/fora.v1.ExchangeService`,
			// Schemeless. A plain URL parse reads "user" as the scheme and finds no
			// userinfo at all, while the anchor check recovers the host and matches
			// it — so this is the shape a rule that reads the reference twice lets
			// through.
			`user:pass@${origin.host}/fora.v1.ExchangeService`,
		]) {
			origin.manifest(manifest(ep));
			await expect(r.resolveEndpoint(origin.host)).rejects.toBeInstanceOf(EndpointRefused);
		}
	});
});

describe("createWellKnownEndpointResolver (part 3)", () => {
	test("does not cache a refused endpoint", async ({ origin }) => {
		origin.manifest(manifest("https://cdn.other.example/fora.v1.ExchangeService"));
		const r = createWellKnownEndpointResolver({ ttlMs: HOUR_MS, ca: origin.trust });
		await expect(r.resolveEndpoint(origin.host)).rejects.toBeInstanceOf(EndpointRefused);
		// The Exchange fixes its manifest. A resolver that had cached the refused
		// value would keep refusing for the whole TTL.
		const ep = `https://${origin.host}/fora.v1.ExchangeService`;
		origin.manifest(manifest(ep));
		expect(await r.resolveEndpoint(origin.host)).toBe(ep);
	});

	test("refuses to resolve a host that is not a bare host", async ({ origin }) => {
		origin.manifest(manifest(`https://${origin.host}/fora.v1.ExchangeService`));
		const r = createWellKnownEndpointResolver({ ca: origin.trust });
		// The fetch URL is built by concatenation, so a smuggled path would choose
		// WHAT gets fetched. Refused before the network, so the origin is never hit.
		//
		// The refusal is the invalid-host fault, NOT EndpointRefused: the bad value
		// is the caller's argument, and no manifest was read to have a verdict on.
		for (const bad of [`${origin.host}/.well-known/evil.json`, `https://${origin.host}`, ""]) {
			await expect(r.resolveEndpoint(bad)).rejects.toThrow(/not a usable host/);
		}
		expect(origin.hits(WellKnownPath)).toBe(0);
		// Positive control: the same resolver reaches the origin for a bare host.
		await r.resolveEndpoint(origin.host);
		expect(origin.hits(WellKnownPath)).toBe(1);
	});

	// The bare-host check is documented as running BEFORE the allow overlay and before
	// the network. Three comments say so and nothing tested it: a resolver that ran the
	// overlay first, or built the URL and dialled, would satisfy every other case here.
	test("refuses a host that is not bare before the overlay and before the network", async ({ origin }) => {
		origin.manifest(manifest(`https://${origin.host}/v1`));
		const asked: string[] = [];
		const r = createWellKnownEndpointResolver({
			allow: (id) => {
				asked.push(id);
				return true;
			},
			ca: origin.trust,
		});
		await expect(r.resolveEndpoint("a.example/.well-known/evil.json")).rejects.toThrow(/not a usable host/);
		expect(asked).toEqual([]);
		expect(origin.requests).toEqual([]);
		// Positive control: a bare host reaches the overlay and the origin.
		await r.resolveEndpoint(origin.host);
		expect(asked).toEqual([origin.host]);
		expect(origin.requests).toHaveLength(1);
	});
});
