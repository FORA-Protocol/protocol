// Replay of the shared manifest-version corpus, driven two ways.
//
// The pure rule (manifestVersionRefusal) is replayed row by row against the Go
// emitter's verdicts. Then the same rows are driven through the REAL endpoint
// resolver against an origin peer serving the manifest, so the test proves the resolver
// applies the rule before it reads the endpoint — a refused document's endpoint
// is a perfectly usable one, so the refusal can only be the version gate.
//
// `present` is its own column because an absent member is not a string: the
// resolver reads `doc.ver` and gets undefined, which is the path the `absent`
// row must exercise. Pinned to manifest-version-vectors.json.

import { describe } from "vitest";
import vectorsFile from "../../go/helpers/testdata/manifest-version-vectors.json";
import { createWellKnownEndpointResolver, ManifestVersionRefused } from "../resolvers/index.ts";
import { manifestVersionRefusal, WellKnownManifestVersion, WellKnownPath } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { rejection } from "./harness/client.ts";
import { ACCEPTED, refusalOutcome } from "./harness/corpus.ts";
import { MANIFEST_HEADERS, manifestJson, type Origin } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

type ManifestVersionVector = (typeof vectorsFile.manifest_version)[number];

const vectors = vectorsFile.manifest_version;
const accepted = vectors.filter((v) => v.outcome === ACCEPTED);
const refused = vectors.filter((v) => v.outcome !== ACCEPTED);
const absent = vectors.filter((v) => !v.present);

/** The value the resolver sees: the string when present, undefined when absent. */
const verOf = (v: ManifestVersionVector): string | undefined => (v.present ? v.ver : undefined);

/** The endpoint the origin's manifests advertise. */
const endpointOf = (origin: Origin) => `${origin.url}/fora.v1.ExchangeService`;

/** Makes `origin` serve the vector's manifest with a usable endpoint; an absent row omits
 * `ver`. */
function serveManifestFor(origin: Origin, v: ManifestVersionVector): void {
	origin.manifest(Answer.bytes(manifestJson(endpointOf(origin), verOf(v) ?? null), 200, MANIFEST_HEADERS));
}

const resolverOver = (origin: Origin) => createWellKnownEndpointResolver({ ca: origin.trust, ttlMs: 3_600_000 });

describe("manifest-version corpus", () => {
	test("every partition is non-empty", () => {
		expect(accepted.length).toBeGreaterThan(0);
		expect(refused.length).toBeGreaterThan(0);
		expect(absent.length).toBeGreaterThan(0);
	});

	test("the current constant is in the accepted partition", () => {
		expect(accepted.some((v) => v.present && v.ver === WellKnownManifestVersion)).toBe(true);
	});

	for (const v of vectors) {
		test(`pure rule: ${v.name} → ${v.outcome}`, () => {
			const refusal = manifestVersionRefusal(verOf(v));
			expect(refusalOutcome(refusal), refusal?.message).toBe(v.outcome);
		});
	}

	for (const v of accepted) {
		test(`resolver accepts and reads the endpoint: ${v.name}`, async ({ origin }) => {
			serveManifestFor(origin, v);
			await expect(resolverOver(origin).resolveEndpoint(origin.host)).resolves.toBe(endpointOf(origin));
		});
	}

	for (const v of refused) {
		test(`resolver refuses with the version verdict: ${v.name}`, async ({ origin }) => {
			serveManifestFor(origin, v);
			// A refused document's endpoint is usable, so the refusal can only be the
			// version gate — and ManifestVersionRefused is its own class, not a
			// subclass of any other verdict, so the instance check is the whole assertion.
			const err = await rejection(resolverOver(origin).resolveEndpoint(origin.host), ManifestVersionRefused);
			expect(refusalOutcome(err)).toBe(v.outcome);
		});
	}

	test("the version gate precedes the endpoint gate", async ({ origin }) => {
		origin.manifest(Answer.bytes(manifestJson(undefined, "2.0"), 200, MANIFEST_HEADERS));
		const r = resolverOver(origin);
		await expect(r.resolveEndpoint(origin.host)).rejects.toBeInstanceOf(ManifestVersionRefused);
	});

	test("a refusal is not cached", async ({ origin }) => {
		let served = "2.0";
		origin.route(WellKnownPath, () => Answer.bytes(manifestJson(endpointOf(origin), served), 200, MANIFEST_HEADERS));
		const r = resolverOver(origin);
		await expect(r.resolveEndpoint(origin.host)).rejects.toBeInstanceOf(ManifestVersionRefused);
		served = WellKnownManifestVersion;
		await expect(r.resolveEndpoint(origin.host)).resolves.toBe(endpointOf(origin));
		expect(origin.requests).toHaveLength(2);
	});
});
