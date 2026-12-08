import { describe } from "vitest";
import {
	createWellKnownRequirementsReader,
	ExchangeNotPermitted,
	ManifestNotExchange,
	ManifestUnusable,
	ManifestVersionRefused,
} from "../resolvers/index.ts";
import { WellKnownManifestVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { rejection, TERMS_DIGEST } from "./harness/client.ts";
import { MANIFEST_HEADERS, manifestJson, type Origin } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

const SCHEMA = `{"type":"object","required":["legal_entity"],"properties":{"legal_entity":{"type":"string"}}}`;

function manifest(origin: Origin, extra: Record<string, unknown> = {}, role: unknown = "ROLE_EXCHANGE"): string {
	return manifestJson(origin.url, undefined, { ...extra, role });
}

/** The reader over `origin`'s trust, with `origin` serving `body` as its manifest. */
const reader = (origin: Origin, body: string, allow?: (d: string) => boolean) => {
	origin.manifest(Answer.bytes(body, 200, MANIFEST_HEADERS));
	return {
		r: createWellKnownRequirementsReader({ ca: origin.trust, ...(allow !== undefined ? { allow } : {}) }),
		hits: () => origin.requests.length,
	};
};

describe("the registration-requirements reader", () => {
	test("reads the digest and compiles the published schema", async ({ origin }) => {
		const registration = { data_schema: JSON.parse(SCHEMA) };
		const { r } = reader(origin, manifest(origin, { terms_digest: TERMS_DIGEST, account_registration: registration }));
		const got = await r.resolveRegistrationRequirements(origin.host);
		expect(got.termsDigest).toBe(TERMS_DIGEST);
		expect(got.verdict).toBe("accepted");
		// The schema is the one that was served, not merely present.
		expect(got.schema?.validate({}).length).toBeGreaterThan(0);
		expect(got.schema?.validate({ legal_entity: "Thistlecomb" })).toEqual([]);
	});

	test("fetches afresh on every read", async ({ origin }) => {
		const { r, hits } = reader(origin, manifest(origin, { terms_digest: TERMS_DIGEST }));
		await r.resolveRegistrationRequirements(origin.host);
		await r.resolveRegistrationRequirements(origin.host);
		expect(hits()).toBe(2);
	});

	test("treats publishing neither member as a normal answer", async ({ origin }) => {
		const { r } = reader(origin, manifest(origin));
		const got = await r.resolveRegistrationRequirements(origin.host);
		expect(got.termsDigest).toBeUndefined();
		expect(got.schema).toBeNull();
		expect(got.verdict).toBe("not_published");
	});

	test("reports a refused schema as a verdict, never as a throw", async ({ origin }) => {
		const { r } = reader(
			origin,
			manifest(origin, {
				account_registration: {
					data_schema: { $schema: "https://json-schema.org/draft/2019-09/schema", type: "object" },
				},
			}),
		);
		const got = await r.resolveRegistrationRequirements(origin.host);
		expect(got.verdict).toBe("wrong_dialect");
		expect(got.schema).toBeNull();
	});

	// The cap is defined over the bytes AS SERVED. A schema padded past the cap on
	// the wire that would minify under it must be refused here exactly as the
	// Exchange refuses it, or a client pre-checks against a schema nobody enforces.
	test("measures the schema over the served bytes, not a re-encoding", async ({ origin }) => {
		const padded = `{"type":"object",${" ".repeat(20_000)}"title":"x"}`;
		const body =
			`{"ver":"${WellKnownManifestVersion}","role":"ROLE_EXCHANGE",` +
			`"account_registration":{"data_schema":${padded}}}`;
		const { r } = reader(origin, body);
		const got = await r.resolveRegistrationRequirements(origin.host);
		expect(got.verdict).toBe("too_large");
	});

	test("refuses before dialling", async ({ origin }) => {
		const bad = reader(origin, manifest(origin));
		await expect(bad.r.resolveRegistrationRequirements(`${origin.host}/path`)).rejects.toThrow();
		expect(bad.hits()).toBe(0);

		const blocked = reader(origin, manifest(origin), () => false);
		await expect(blocked.r.resolveRegistrationRequirements(origin.host)).rejects.toBeInstanceOf(ExchangeNotPermitted);
		expect(blocked.hits()).toBe(0);
	});
});

describe("the registration-requirements reader", () => {
	test("refuses a manifest that is not an Exchange", async ({ origin }) => {
		for (const body of [
			manifest(origin, {}, "ROLE_BROKER"),
			manifest(origin, {}, "ROLE_AGENT"),
			manifest(origin, {}, "ROLE_PUBLISHER"),
			// No role at all, on a well-versioned document: the version gate passes, so
			// what refuses it is the role check. The contract makes the field required,
			// so reading silence as assent would leave the check advisory.
			`{"ver":"${WellKnownManifestVersion}","endpoint":"${origin.url}"}`,
		]) {
			const { r } = reader(origin, body);
			await expect(r.resolveRegistrationRequirements(origin.host)).rejects.toBeInstanceOf(ManifestNotExchange);
		}
	});

	test("accepts the role as a proto-JSON number", async ({ origin }) => {
		const { r } = reader(origin, manifest(origin, {}, 2));
		await expect(r.resolveRegistrationRequirements(origin.host)).resolves.toBeDefined();
	});

	// A document whose version this reader cannot classify is refused before any other
	// member is read — the contract's rule for every consumer of this document, not only
	// for the face that reads an endpoint out of it. The digest it would otherwise return
	// is copied onto a field the request signature covers.
	//
	// The bare `null` row is here because the three languages used to disagree about it:
	// Go reached "not an Exchange" and both ports raised a transport failure, so the same
	// bytes were a final refusal in one language and a retry-forever in the other two.
	describe("a document version it cannot classify", () => {
		for (const [name, body] of [
			["absent", (origin: Origin) => `{"role":"ROLE_EXCHANGE","endpoint":"${origin.url}"}`],
			["unrecognised major", () => `{"ver":"2.0","role":"ROLE_EXCHANGE"}`],
			["not MAJOR.MINOR", () => `{"ver":"v1","role":"ROLE_EXCHANGE"}`],
			["not a string", () => `{"ver":1,"role":"ROLE_EXCHANGE"}`],
			["a bare null document", () => `null`],
		] as const) {
			test(`is refused: ${name}`, async ({ origin }) => {
				const { r } = reader(origin, body(origin));
				const err = await rejection(r.resolveRegistrationRequirements(origin.host), ManifestUnusable);
				// The seams' vocabularies are disjoint, and this is where that is kept true: a
				// caller classifying against the ENDPOINT contract must not reach a registration
				// verdict through its class.
				expect(err).not.toBeInstanceOf(ManifestVersionRefused);
			});
		}
	});
});
