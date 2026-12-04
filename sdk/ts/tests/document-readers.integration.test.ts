// The public document readers, driven against an origin on the peer network.
//
// Each reader dials through guardedFetchFromEnv by default, which trusts the run's test CA
// through `ca` and keeps both guards on: the path under test is the default one. Two cases
// show the guards refuse a target that would otherwise be read. The verdicts on the bytes
// themselves are pinned across the three languages by the document-check and license-digest
// corpora; this suite proves the readers reach those checks over HTTP, and that each failure
// rejects with its typed error rather than resolving to undefined.

import { describe } from "vitest";
import { checkStrict, StrictViolation } from "../client/index.ts";
import {
	DigestMismatch,
	DirectoryResponseUnsigned,
	DirectoryUnavailable,
	DocumentNotFound,
	MANIFEST_MEDIA_TYPE,
	ManifestVersionRefused,
	MediaTypeRefused,
	RedirectRefused,
	readLicenseDocument,
	readManifest,
	readRevocationList,
	readWBADirectory,
	WBA_DIRECTORY_MEDIA_TYPE,
	WBA_DIRECTORY_PATH,
} from "../resolvers/index.ts";
import { WellKnownPath } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { rejection, TERMS_DIGEST, thrown } from "./harness/client.ts";
import { type KeyPair, sha256Digest } from "./harness/keys.ts";
import { manifestJson, type Origin, registerKey, signedDirectoryHeaders, wbaJwk } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

const LICENSE_TEXT = "Licensed for retrieval-augmented answers, attribution required.\n";
// The key of the authentication page's directory example; its seed is the RFC 8032
// test-1 seed, registered with the harness (registerKey) so a served directory can be signed by it.
const JWK_SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const JWK = wbaJwk("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "2026-05-01T00:00:00Z", "2027-05-01T00:00:00Z");

interface Served {
	body: string;
	contentType?: string; // undefined sends no Content-Type
	status?: number;
	// Sign the response as a key directory, by every listed registered key or only by
	// those named here. The signature headers are added beside contentType.
	signedBy?: readonly string[] | "all";
	location?: string;
}

const EXCHANGE_URL = "https://exchange.fora.test";

/** Registers the key of JWK, so a directory listing it is served signed by it. */
async function registerSigner(keys: { fromSeed(hex: string): Promise<KeyPair> }): Promise<void> {
	registerKey(await keys.fromSeed(JWK_SEED));
}

/** Serves `served` as the key directory of `origin`, with JWK's key registered to sign it. */
async function serveDirectory(origin: Origin, keys: { fromSeed(hex: string): Promise<KeyPair> }, served: Served) {
	await registerSigner(keys);
	serve(origin, WBA_DIRECTORY_PATH, served);
}

/** Serves `served` at `path` of `origin`. */
function serve(origin: Origin, path: string, served: Served): void {
	origin.route(path, async (req) => {
		const fields: Record<string, string> =
			served.contentType === undefined ? {} : { "content-type": served.contentType };
		if (served.location !== undefined) fields.location = served.location;
		if (served.signedBy !== undefined) {
			const signedBy = served.signedBy === "all" ? undefined : served.signedBy;
			const { "content-type": _media, ...signature } = await signedDirectoryHeaders(
				req.header("host") ?? origin.host,
				served.body,
				signedBy,
			);
			Object.assign(fields, signature);
		}
		return Answer.bytes(served.body, served.status ?? 200, fields);
	});
}

describe("readManifest", () => {
	test("returns the parsed manifest and its media type", async ({ origin }) => {
		serve(origin, WellKnownPath, {
			body: manifestJson(`${EXCHANGE_URL}/rpc`),
			contentType: `${MANIFEST_MEDIA_TYPE}; charset=utf-8`,
		});
		const doc = await readManifest(origin.host, { ca: origin.trust });
		expect(doc.message.role).toBe("ROLE_EXCHANGE");
		expect(doc.message.endpoint).toBe(`${EXCHANGE_URL}/rpc`);
		expect(doc.mediaType).toBe(MANIFEST_MEDIA_TYPE);
		expect(doc.url).toBe(`https://${origin.host}${WellKnownPath}`);
	});

	test.for([
		[
			"an unknown member",
			{ body: manifestJson(undefined, undefined, { endpoints: [] }), contentType: MANIFEST_MEDIA_TYPE },
			StrictViolation,
		],
		[
			"a broken cross-field rule",
			{ body: manifestJson(undefined, undefined, { terms_digest: TERMS_DIGEST }), contentType: MANIFEST_MEDIA_TYPE },
			StrictViolation,
		],
		["the wrong media type", { body: manifestJson(), contentType: "text/plain" }, MediaTypeRefused],
		["no media type", { body: manifestJson() }, MediaTypeRefused],
		[
			"a version read before the rest",
			{ body: manifestJson(undefined, "2.0", { endpoints: [] }), contentType: MANIFEST_MEDIA_TYPE },
			ManifestVersionRefused,
		],
		["a document that is not published", { body: "", contentType: "application/json", status: 404 }, DocumentNotFound],
		[
			"a document the host cannot serve",
			{ body: "", contentType: "application/json", status: 503 },
			DirectoryUnavailable,
		],
	] as [string, Served, new (...args: never[]) => Error][])("refuses %s", async ([_name, served, want], { origin }) => {
		serve(origin, WellKnownPath, served);
		await expect(readManifest(origin.host, { ca: origin.trust })).rejects.toBeInstanceOf(want);
		expect(origin.requests, "the manifest was read").toHaveLength(1);
	});

	test("refuses a value that is not a bare host before dialling", async ({ origin }) => {
		await expect(readManifest(`${origin.host}/elsewhere`, { ca: origin.trust })).rejects.toThrow(/not a bare host/);
	});

	test("dials through the address guard", async ({ origin, blocked }) => {
		serve(origin, WellKnownPath, { body: manifestJson(), contentType: MANIFEST_MEDIA_TYPE });
		// Positive control: the same read of the peer succeeds, so the refusal below is the guard's.
		await expect(readManifest(origin.host, { ca: origin.trust })).resolves.toBeDefined();
		await expect(readManifest(blocked.host, { ca: origin.trust })).rejects.toBeInstanceOf(DirectoryUnavailable);
	});

	test("dials through the scheme guard", async ({ origin }) => {
		serve(origin, WellKnownPath, { body: manifestJson(), contentType: MANIFEST_MEDIA_TYPE });
		await expect(readManifest(origin.host, { ca: origin.trust })).resolves.toBeDefined();
		const reads = origin.requests.length;
		await expect(readManifest(origin.host, { ca: origin.trust, scheme: "http" })).rejects.toBeInstanceOf(
			DirectoryUnavailable,
		);
		expect(origin.requests, "the plaintext read sent nothing").toHaveLength(reads);
	});
});

describe("readWBADirectory", () => {
	test("reads by domain and by URL", async ({ origin, keys }) => {
		await serveDirectory(origin, keys, {
			body: JSON.stringify({ keys: [JWK] }),
			contentType: WBA_DIRECTORY_MEDIA_TYPE,
			signedBy: "all",
		});
		for (const ref of [origin.host, `https://${origin.host}${WBA_DIRECTORY_PATH}`]) {
			const doc = await readWBADirectory(ref, { ca: origin.trust });
			expect(doc.message.keys?.map((k) => k.x)).toEqual([JWK.x]);
			expect(doc.mediaType).toBe(WBA_DIRECTORY_MEDIA_TYPE);
		}
	});

	test.for(["application/json", "application/jwk-set+json"])("refuses a directory served as %s", async (contentType, {
		origin,
		keys,
	}) => {
		await serveDirectory(origin, keys, { body: JSON.stringify({ keys: [JWK] }), contentType, signedBy: "all" });
		await expect(readWBADirectory(origin.host, { ca: origin.trust })).rejects.toBeInstanceOf(MediaTypeRefused);
	});

	test("refuses a key carrying a kid", async ({ origin, keys }) => {
		await serveDirectory(origin, keys, {
			body: JSON.stringify({ keys: [{ ...JWK, kid: "k1" }] }),
			contentType: WBA_DIRECTORY_MEDIA_TYPE,
			signedBy: "all",
		});
		await expect(readWBADirectory(origin.host, { ca: origin.trust })).rejects.toBeInstanceOf(StrictViolation);
	});

	test("refuses a directory whose response no listed key signed", async ({ origin, keys }) => {
		await serveDirectory(origin, keys, {
			body: JSON.stringify({ keys: [JWK] }),
			contentType: WBA_DIRECTORY_MEDIA_TYPE,
		});
		await expect(readWBADirectory(origin.host, { ca: origin.trust })).rejects.toBeInstanceOf(DirectoryResponseUnsigned);
	});

	test("refuses a directory listing a key that did not sign, even when another did", async ({ origin, keys }) => {
		const other = { ...JWK, x: "ujxzXNvkI15srfgcQSuIOjRy0QRfrqGJ9YT4vspG40M" };
		await serveDirectory(origin, keys, {
			body: JSON.stringify({ keys: [JWK, other] }),
			contentType: WBA_DIRECTORY_MEDIA_TYPE,
			signedBy: [JWK.x],
		});
		await expect(readWBADirectory(origin.host, { ca: origin.trust })).rejects.toBeInstanceOf(DirectoryResponseUnsigned);
	});

	test("reads a directory listing no key, which has nothing to sign", async ({ origin }) => {
		serve(origin, WBA_DIRECTORY_PATH, { body: JSON.stringify({ keys: [] }), contentType: WBA_DIRECTORY_MEDIA_TYPE });
		expect((await readWBADirectory(origin.host, { ca: origin.trust })).message.keys ?? []).toEqual([]);
	});

	test("refuses a directory reached through a redirect", async ({ origin, keys }) => {
		await registerSigner(keys);
		// The redirect lands on a directory that would be accepted on its own, so only a
		// reader that refuses to follow fails here.
		serve(origin, WBA_DIRECTORY_PATH, { body: "", status: 302, location: "/elsewhere" });
		serve(origin, "/elsewhere", {
			body: JSON.stringify({ keys: [JWK] }),
			contentType: WBA_DIRECTORY_MEDIA_TYPE,
			signedBy: "all",
		});
		await expect(readWBADirectory(`https://${origin.host}/elsewhere`, { ca: origin.trust })).resolves.toBeDefined();
		const err = await rejection(readWBADirectory(origin.host, { ca: origin.trust }), RedirectRefused);
		expect(err).toBeInstanceOf(DirectoryUnavailable);
	});

	test("reports a directory that is not published as a missing document", async ({ origin }) => {
		const err = await rejection(readWBADirectory(origin.host, { ca: origin.trust }), DocumentNotFound);
		expect(err).toBeInstanceOf(DirectoryUnavailable);
	});
});

describe("readRevocationList", () => {
	test("returns the snapshot whatever media type it is served under", async ({ origin }) => {
		serve(origin, "/revoked", {
			body: '{"as_of":"2026-05-01T12:00:00Z","revoked":["tp"]}',
			contentType: "text/plain",
		});
		const doc = await readRevocationList(`https://${origin.host}/revoked`, { ca: origin.trust });
		expect(doc.message.revoked).toEqual(["tp"]);
		expect(doc.mediaType).toBe("text/plain");
	});

	test.for([
		["an unknown member", '{"as_of":"2026-05-01T12:00:00Z","revoked":[],"next":"x"}'],
		["a timestamp that is not RFC 3339", '{"as_of":"yesterday","revoked":[]}'],
	])("refuses %s", async ([_name, body], { origin }) => {
		serve(origin, "/revoked", { body: body as string, contentType: "application/json" });
		await expect(readRevocationList(`https://${origin.host}/revoked`, { ca: origin.trust })).rejects.toBeInstanceOf(
			StrictViolation,
		);
	});
});

describe("readLicenseDocument", () => {
	test("verifies the digest", async ({ origin }) => {
		serve(origin, "/terms", { body: LICENSE_TEXT, contentType: "text/plain; charset=utf-8" });
		const doc = await readLicenseDocument(
			{ uri: `https://${origin.host}/terms`, uri_digest: await sha256Digest(LICENSE_TEXT) },
			{ ca: origin.trust },
		);
		expect(new TextDecoder().decode(doc.body)).toBe(LICENSE_TEXT);
		expect(doc.digest).toBe(await sha256Digest(LICENSE_TEXT));
		expect(doc.mediaType).toBe("text/plain");
	});

	test("refuses a digest mismatch", async ({ origin }) => {
		serve(origin, "/terms", {
			body: `${LICENSE_TEXT}Amended after the offer was signed.
`,
			contentType: "text/plain",
		});
		await expect(
			readLicenseDocument(
				{ uri: `https://${origin.host}/terms`, uri_digest: await sha256Digest(LICENSE_TEXT) },
				{ ca: origin.trust },
			),
		).rejects.toBeInstanceOf(DigestMismatch);
	});

	test("refuses a uri without a digest before dialling", async ({ origin }) => {
		await expect(
			readLicenseDocument({ uri: `https://${origin.host}/terms` }, { ca: origin.trust }),
		).rejects.toBeInstanceOf(StrictViolation);
	});

	test("reports a scheme it will not dial as unavailable", async ({ origin }) => {
		await expect(
			readLicenseDocument(
				{ uri: "tdl:ai-terms/2026", uri_digest: await sha256Digest(LICENSE_TEXT) },
				{ ca: origin.trust },
			),
		).rejects.toBeInstanceOf(DirectoryUnavailable);
	});

	test("refuses a license with no uri", async ({ origin }) => {
		await expect(readLicenseDocument({ id: "CC-BY-4.0" }, { ca: origin.trust })).rejects.toThrow(/no uri/);
	});
});

describe("checkStrict", () => {
	test("accepts a valid message and names a violation", () => {
		checkStrict("fora.v1.KeyRevocationList", { as_of: "2026-05-01T12:00:00Z", revoked: [] });
		const err = thrown(() => checkStrict("fora.v1.KeyRevocationList", { revokedd: [] }), StrictViolation);
		expect(err.messageName).toBe("fora.v1.KeyRevocationList");
		expect(err.violation).toContain("revokedd");
	});

	test("refuses the lowerCamel spelling and reads null as absent", () => {
		expect(() => checkStrict("fora.v1.WellKnownManifest", { role: "ROLE_EXCHANGE", termsUri: "x" })).toThrow(
			StrictViolation,
		);
		checkStrict("fora.v1.WellKnownManifest", { role: "ROLE_EXCHANGE", endpoint: null });
	});

	test("checks a message the SDK does not bundle against the schema it is given", async () => {
		const schema = (
			await import("../../../gen/jsonschema/fora.v1.Quota.schema.strict.json", { with: { type: "json" } })
		).default;
		expect(() => checkStrict("fora.v1.Quota", { limit: "0" }, schema)).toThrow(StrictViolation);
		expect(() => checkStrict("fora.v1.Quota", {})).toThrow(/no strict schema/);
	});
});
