// The public document readers, driven against an origin on the peer network.
//
// Each reader dials through createGuardedFetch by default, which trusts the run's test CA
// through `ca` and keeps both guards on, with no switch: the path under test is the default
// one. Two cases show the guards refuse a target that would otherwise be read, each with
// the reason token it reports. The verdicts on the bytes
// themselves are pinned across the three languages by the document-check and license-digest
// corpora; this suite proves the readers reach those checks over HTTP, and that each failure
// rejects with its typed error rather than resolving to undefined.

import { describe } from "vitest";
import { checkStrict, StrictViolation } from "../client/index.ts";
import type { DirectoryResponseWindow } from "../core/directory-response.ts";
import {
	DigestMismatch,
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
	SsrfBlockedError,
	WBA_DIRECTORY_MEDIA_TYPE,
	WBA_DIRECTORY_PATH,
} from "../resolvers/index.ts";
import { RefusalError, refusalReason } from "../src/refusal.ts";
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
	// The window of that signature, unix seconds; the wide default when absent.
	window?: DirectoryResponseWindow;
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
				served.window,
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
		const err = await rejection(readManifest(`${origin.host}/elsewhere`, { ca: origin.trust }));
		expect(refusalReason(err)).toBe("invalid_host");
	});

	test("dials through the address guard", async ({ origin, blocked }) => {
		serve(origin, WellKnownPath, { body: manifestJson(), contentType: MANIFEST_MEDIA_TYPE });
		// Positive control: the same read of the peer succeeds, so the refusal below is the guard's.
		await expect(readManifest(origin.host, { ca: origin.trust })).resolves.toBeDefined();
		const err = await rejection(readManifest(blocked.host, { ca: origin.trust }), DirectoryUnavailable);
		expect(refusalReason(err)).toBe("address_refused");
	});

	test("dials through the scheme guard", async ({ origin }) => {
		serve(origin, WBA_DIRECTORY_PATH, { body: JSON.stringify({ keys: [] }), contentType: WBA_DIRECTORY_MEDIA_TYPE });
		await expect(readWBADirectory(origin.host, { ca: origin.trust })).resolves.toBeDefined();
		const reads = origin.requests.length;
		const err = await rejection(
			readWBADirectory(`http://${origin.host}${WBA_DIRECTORY_PATH}`, { ca: origin.trust }),
			DirectoryUnavailable,
		);
		expect(refusalReason(err)).toBe("scheme_refused");
		expect(origin.requests, "the plaintext read sent nothing").toHaveLength(reads);
	});
});

describe("the refusal token a read reports", () => {
	// A read starts only at an http(s) URL. Any other scheme is refused with the scheme
	// refusal, as the same scheme in a redirect's Location is, before anything is dialled.
	test("refuses a start URL out of http(s) with scheme_refused", async ({ origin }) => {
		const err = await rejection(
			readRevocationList(`ftp://${origin.host}/revoked`, { ca: origin.trust }),
			DirectoryUnavailable,
		);
		expect(refusalReason(err)).toBe("scheme_refused");
		expect(origin.requests).toEqual([]);
	});

	// A Location that does not parse names no request, so the step refuses it with
	// malformed_url, the token a URL that does not parse carries everywhere else; one that
	// carries credentials would send a different request from the one the URL names, so the
	// step refuses it with redirect_refused; and a step down from https to plaintext http is
	// the scheme refusal, scheme_refused. The read follows its redirects itself, so nothing
	// past the first request reaches the origin.
	test.for([
		["https://[::1/", "malformed_url"],
		["https://user:secret@publisher.example/elsewhere", "redirect_refused"],
		["http://publisher.example/elsewhere", "scheme_refused"],
	])("refuses a redirect to %s with %s", async ([location, token], { origin }) => {
		serve(origin, WellKnownPath, { body: "", status: 302, location: location as string });
		const err = await rejection(readManifest(origin.host, { ca: origin.trust }), DirectoryUnavailable);
		expect(refusalReason(err)).toBe(token);
		expect(origin.requests.map((r) => r.path)).toEqual([WellKnownPath]);
	});

	// A redirect with no Location names no target, so it is the read's answer, as in Go and
	// Python: a status that is not 200, refused as document_unavailable.
	test.for([
		["no Location", {}],
		["an empty Location", { location: "" }],
	] as [string, Partial<Served>][])("answers a redirect with %s as its status", async ([_name, fields], { origin }) => {
		serve(origin, WellKnownPath, { body: "", status: 302, ...fields });
		const err = await rejection(readManifest(origin.host, { ca: origin.trust }), DirectoryUnavailable);
		expect(err.message).toContain("status 302");
		expect(refusalReason(err)).toBe("document_unavailable");
		expect(origin.requests.map((r) => r.path)).toEqual([WellKnownPath]);
	});

	// A full URL is read as given, so one that does not form a request is refused with
	// malformed_url before anything is dialled. No guard check runs, so the refusal is a
	// plain RefusalError, as in Go and Python, and not a guard refusal.
	test("refuses a URL that does not form a request with malformed_url", async ({ origin }) => {
		const err = await rejection(
			readWBADirectory(`https://::1${WBA_DIRECTORY_PATH}`, { ca: origin.trust }),
			DirectoryUnavailable,
		);
		expect(refusalReason(err)).toBe("malformed_url");
		expect(err.cause).toBeInstanceOf(RefusalError);
		expect(err.cause).not.toBeInstanceOf(SsrfBlockedError);
		expect(origin.requests).toEqual([]);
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

	test("reads a directory whose response no listed key signed", async ({ origin, keys }) => {
		await serveDirectory(origin, keys, {
			body: JSON.stringify({ keys: [JWK] }),
			contentType: WBA_DIRECTORY_MEDIA_TYPE,
		});
		expect((await readWBADirectory(origin.host, { ca: origin.trust })).message.keys).toHaveLength(1);
	});

	test("reads a directory whose response signature expired long before the clock", async ({ origin, keys }) => {
		await serveDirectory(origin, keys, {
			body: JSON.stringify({ keys: [JWK] }),
			contentType: WBA_DIRECTORY_MEDIA_TYPE,
			signedBy: "all",
			window: { created: 1_000_000_000, expires: 1_000_000_060 },
		});
		expect((await readWBADirectory(origin.host, { ca: origin.trust })).message.keys).toHaveLength(1);
	});

	test("reads a directory listing a key that did not sign, beside one that did", async ({ origin, keys }) => {
		const other = { ...JWK, x: "ujxzXNvkI15srfgcQSuIOjRy0QRfrqGJ9YT4vspG40M" };
		await serveDirectory(origin, keys, {
			body: JSON.stringify({ keys: [JWK, other] }),
			contentType: WBA_DIRECTORY_MEDIA_TYPE,
			signedBy: [JWK.x],
		});
		expect((await readWBADirectory(origin.host, { ca: origin.trust })).message.keys).toHaveLength(2);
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
