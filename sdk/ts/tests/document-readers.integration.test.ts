// The public document readers, driven against a real in-process origin.
//
// Each reader dials through createGuardedFetch by default, which refuses the loopback
// origin and plaintext and has no switch. So the suite addresses the origin over https and
// injects a fetch that routes it to the plaintext listener, the way a sandbox reaches a
// private origin; two cases leave the default in place and show it refused. The verdicts on the bytes themselves are pinned across the
// three languages by the document-check and license-digest corpora; this suite proves the
// readers reach those checks over HTTP, and that each failure rejects with its typed error
// rather than resolving to undefined.
import { createHash } from "node:crypto";
import { createServer, type Server } from "node:http";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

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
	SsrfBlockedError,
	WBA_DIRECTORY_MEDIA_TYPE,
	WBA_DIRECTORY_PATH,
} from "../resolvers/index.ts";
import { RefusalError, refusalReason } from "../src/refusal.ts";
import { close, listen } from "./loopback-listener.ts";
import { recordingFetch, urlsOf } from "./recorders.ts";
import { httpsToLoopback, registerSeed, signedDirectoryHeaders } from "./resolvers-harness.ts";
import { isolateSsrfEnv } from "./ssrf-env.ts";
import { hexToBytes } from "./wba-fixtures.ts";

const MANIFEST_PATH = "/.well-known/fora.json";
const LICENSE_TEXT = "Licensed for retrieval-augmented answers, attribution required.\n";
// The key of the authentication page's directory example; its seed is the RFC 8032
// test-1 seed, registered with the harness so a served directory can be signed by it.
const JWK_SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const JWK = {
	kty: "OKP",
	crv: "Ed25519",
	use: "sig",
	alg: "EdDSA",
	x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
	not_before: "2026-05-01T00:00:00Z",
	not_after: "2027-05-01T00:00:00Z",
};

interface Served {
	body: string;
	contentType?: string; // undefined sends no Content-Type
	status?: number;
	// Sign the response as a key directory, by every listed registered key or only by
	// those named here. The signature headers are added beside contentType.
	signedBy?: readonly string[] | "all";
	location?: string;
}

let server: Server;
let host: string;
let docs: Map<string, Served>;

isolateSsrfEnv();

beforeEach(async () => {
	docs = new Map();
	server = createServer((req, res) => {
		const doc = docs.get((req.url ?? "").split("?")[0] ?? "");
		if (doc === undefined) {
			res.writeHead(404).end();
			return;
		}
		const headers: Record<string, string> = doc.contentType === undefined ? {} : { "content-type": doc.contentType };
		if (doc.location !== undefined) headers.location = doc.location;
		const signed =
			doc.signedBy === undefined
				? Promise.resolve({})
				: signedDirectoryHeaders(req.headers.host ?? "", doc.body, doc.signedBy === "all" ? undefined : doc.signedBy);
		void signed.then((sig) => {
			const { "content-type": _ignored, ...signature } = sig as Record<string, string>;
			res.writeHead(doc.status ?? 200, { ...headers, ...signature });
			res.end(doc.body);
		});
	});
	({ host } = await listen(server));
});

afterEach(async () => {
	await close(server);
});

const plain = { fetch: httpsToLoopback };

function sha256(text: string): string {
	return `sha256:${createHash("sha256").update(text).digest("hex")}`;
}

describe("readManifest", () => {
	it("returns the parsed manifest and its media type", async () => {
		docs.set(MANIFEST_PATH, {
			body: JSON.stringify({ ver: "1.0", role: "ROLE_EXCHANGE", endpoint: "https://exchange.example/rpc" }),
			contentType: "application/json; charset=utf-8",
		});
		const doc = await readManifest(host, plain);
		expect(doc.message.role).toBe("ROLE_EXCHANGE");
		expect(doc.message.endpoint).toBe("https://exchange.example/rpc");
		expect(doc.mediaType).toBe(MANIFEST_MEDIA_TYPE);
		expect(doc.url).toBe(`https://${host}${MANIFEST_PATH}`);
	});

	it.each([
		[
			"an unknown member",
			{ body: '{"ver":"1.0","role":"ROLE_EXCHANGE","endpoints":[]}', contentType: "application/json" },
			StrictViolation,
		],
		[
			"a broken cross-field rule",
			{
				body: `{"ver":"1.0","role":"ROLE_EXCHANGE","terms_digest":"sha256:${"0".repeat(64)}"}`,
				contentType: "application/json",
			},
			StrictViolation,
		],
		[
			"the wrong media type",
			{ body: '{"ver":"1.0","role":"ROLE_EXCHANGE"}', contentType: "text/plain" },
			MediaTypeRefused,
		],
		["no media type", { body: '{"ver":"1.0","role":"ROLE_EXCHANGE"}' }, MediaTypeRefused],
		[
			"a version read before the rest",
			{ body: '{"ver":"2.0","role":"ROLE_EXCHANGE","endpoints":[]}', contentType: "application/json" },
			ManifestVersionRefused,
		],
		["a document that is not published", { body: "", contentType: "application/json", status: 404 }, DocumentNotFound],
		[
			"a document the host cannot serve",
			{ body: "", contentType: "application/json", status: 503 },
			DirectoryUnavailable,
		],
	] as [string, Served, new (...args: never[]) => Error][])("refuses %s", async (_name, served, want) => {
		docs.set(MANIFEST_PATH, served);
		await expect(readManifest(host, plain)).rejects.toBeInstanceOf(want);
	});

	it("refuses a value that is not a bare host before dialling", async () => {
		await expect(readManifest(`${host}/elsewhere`, plain)).rejects.toThrow(/not a bare host/);
	});

	it("dials through the address guard", async () => {
		docs.set(MANIFEST_PATH, { body: '{"ver":"1.0","role":"ROLE_EXCHANGE"}', contentType: "application/json" });
		const err = await readManifest(host).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(DirectoryUnavailable);
		expect(refusalReason(err)).toBe("address_refused");
	});

	it("dials through the scheme guard", async () => {
		docs.set(WBA_DIRECTORY_PATH, { body: JSON.stringify({ keys: [] }), contentType: WBA_DIRECTORY_MEDIA_TYPE });
		const err = await readWBADirectory(`http://${host}${WBA_DIRECTORY_PATH}`).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(DirectoryUnavailable);
		expect(refusalReason(err)).toBe("scheme_refused");
	});
});

describe("the refusal token a read reports", () => {
	// The read follows its redirects itself, through the same step as the Node transports,
	// so a step down to plaintext http is the scheme refusal and carries its token.
	it("refuses a redirect to plaintext http with the scheme refusal", async () => {
		docs.set(MANIFEST_PATH, { body: "", status: 302, location: `http://${host}/elsewhere` });
		const err = await readManifest(host, plain).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(DirectoryUnavailable);
		expect(refusalReason(err)).toBe("scheme_refused");
	});

	// A read starts only at an http(s) URL. Any other scheme is refused with the scheme
	// refusal, as the same scheme in a redirect's Location is, before anything is dialled.
	it("refuses a start URL out of http(s) with scheme_refused", async () => {
		const recorder = recordingFetch();
		const err = await readRevocationList(`ftp://${host}/revoked`, { fetch: recorder.fetch }).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(DirectoryUnavailable);
		expect(refusalReason(err)).toBe("scheme_refused");
		expect(recorder.calls).toEqual([]);
	});

	// A Location that does not parse names no request, so the step refuses it with
	// malformed_url, the token a URL that does not parse carries everywhere else; one that
	// carries credentials would send a different request from the one the URL names, so the
	// step refuses it with redirect_refused. The step runs above whatever fetch the read is
	// given, so an in-memory one that answers the redirect shows it, and nothing past the
	// first request is handed to it.
	it.each([
		["https://[::1/", "malformed_url"],
		["https://user:secret@publisher.example/elsewhere", "redirect_refused"],
	])("refuses a redirect to %s with %s", async (location, token) => {
		const recorder = recordingFetch(() => new Response(null, { status: 302, headers: { location } }));
		const err = await readManifest("publisher.example", { fetch: recorder.fetch }).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(DirectoryUnavailable);
		expect(refusalReason(err)).toBe(token);
		expect(urlsOf(recorder.calls)).toEqual([`https://publisher.example${MANIFEST_PATH}`]);
	});

	// A redirect with no Location names no target, so it is the read's answer, as in Go and
	// Python: a status that is not 200, refused for no reason token.
	it("answers a redirect with no Location as its status", async () => {
		const recorder = recordingFetch(() => new Response(null, { status: 302 }));
		const err = await readManifest("publisher.example", { fetch: recorder.fetch }).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(DirectoryUnavailable);
		expect((err as Error).message).toContain("status 302");
		expect(refusalReason(err)).toBe("");
		expect(urlsOf(recorder.calls)).toEqual([`https://publisher.example${MANIFEST_PATH}`]);
	});

	// A full URL is read as given, so one that does not form a request is refused with
	// malformed_url before anything is dialled. No guard check runs, so the refusal is a
	// plain RefusalError, as in Go and Python, and not a guard refusal.
	it("refuses a URL that does not form a request with malformed_url", async () => {
		const recorder = recordingFetch();
		const err = await readWBADirectory(`https://::1${WBA_DIRECTORY_PATH}`, { fetch: recorder.fetch }).catch(
			(e: unknown) => e,
		);
		expect(err).toBeInstanceOf(DirectoryUnavailable);
		expect(refusalReason(err)).toBe("malformed_url");
		expect((err as Error).cause).toBeInstanceOf(RefusalError);
		expect((err as Error).cause).not.toBeInstanceOf(SsrfBlockedError);
		expect(recorder.calls).toEqual([]);
	});
});

describe("readWBADirectory", () => {
	beforeEach(async () => {
		await registerSeed(hexToBytes(JWK_SEED));
	});

	it("reads by domain and by URL", async () => {
		docs.set(WBA_DIRECTORY_PATH, {
			body: JSON.stringify({ keys: [JWK] }),
			contentType: WBA_DIRECTORY_MEDIA_TYPE,
			signedBy: "all",
		});
		for (const ref of [host, `https://${host}${WBA_DIRECTORY_PATH}`]) {
			const doc = await readWBADirectory(ref, plain);
			expect(doc.message.keys?.map((k) => k.x)).toEqual([JWK.x]);
			expect(doc.mediaType).toBe(WBA_DIRECTORY_MEDIA_TYPE);
		}
	});

	it.each(["application/json", "application/jwk-set+json"])("refuses a directory served as %s", async (contentType) => {
		docs.set(WBA_DIRECTORY_PATH, { body: JSON.stringify({ keys: [JWK] }), contentType, signedBy: "all" });
		await expect(readWBADirectory(host, plain)).rejects.toBeInstanceOf(MediaTypeRefused);
	});

	it("refuses a key carrying a kid", async () => {
		docs.set(WBA_DIRECTORY_PATH, {
			body: JSON.stringify({ keys: [{ ...JWK, kid: "k1" }] }),
			contentType: WBA_DIRECTORY_MEDIA_TYPE,
			signedBy: "all",
		});
		await expect(readWBADirectory(host, plain)).rejects.toBeInstanceOf(StrictViolation);
	});

	it("refuses a directory whose response no listed key signed", async () => {
		docs.set(WBA_DIRECTORY_PATH, { body: JSON.stringify({ keys: [JWK] }), contentType: WBA_DIRECTORY_MEDIA_TYPE });
		await expect(readWBADirectory(host, plain)).rejects.toBeInstanceOf(DirectoryResponseUnsigned);
	});

	it("refuses a directory listing a key that did not sign, even when another did", async () => {
		const other = { ...JWK, x: "ujxzXNvkI15srfgcQSuIOjRy0QRfrqGJ9YT4vspG40M" };
		docs.set(WBA_DIRECTORY_PATH, {
			body: JSON.stringify({ keys: [JWK, other] }),
			contentType: WBA_DIRECTORY_MEDIA_TYPE,
			signedBy: [JWK.x],
		});
		await expect(readWBADirectory(host, plain)).rejects.toBeInstanceOf(DirectoryResponseUnsigned);
	});

	it("reads a directory listing no key, which has nothing to sign", async () => {
		docs.set(WBA_DIRECTORY_PATH, { body: JSON.stringify({ keys: [] }), contentType: WBA_DIRECTORY_MEDIA_TYPE });
		expect((await readWBADirectory(host, plain)).message.keys ?? []).toEqual([]);
	});

	it("refuses a directory reached through a redirect", async () => {
		// The redirect lands on a directory that would be accepted on its own, so only a
		// reader that refuses to follow fails here.
		docs.set(WBA_DIRECTORY_PATH, { body: "", status: 302, location: "/elsewhere" });
		docs.set("/elsewhere", {
			body: JSON.stringify({ keys: [JWK] }),
			contentType: WBA_DIRECTORY_MEDIA_TYPE,
			signedBy: "all",
		});
		await expect(readWBADirectory(`https://${host}/elsewhere`, plain)).resolves.toBeDefined();
		const err = await readWBADirectory(host, plain).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(RedirectRefused);
		expect(err).toBeInstanceOf(DirectoryUnavailable);
	});

	it("reports a directory that is not published as a missing document", async () => {
		const err = await readWBADirectory(host, plain).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(DocumentNotFound);
		expect(err).toBeInstanceOf(DirectoryUnavailable);
	});
});

describe("readRevocationList", () => {
	it("returns the snapshot whatever media type it is served under", async () => {
		docs.set("/revoked", { body: '{"as_of":"2026-05-01T12:00:00Z","revoked":["tp"]}', contentType: "text/plain" });
		const doc = await readRevocationList(`https://${host}/revoked`, plain);
		expect(doc.message.revoked).toEqual(["tp"]);
		expect(doc.mediaType).toBe("text/plain");
	});

	it.each([
		["an unknown member", '{"as_of":"2026-05-01T12:00:00Z","revoked":[],"next":"x"}'],
		["a timestamp that is not RFC 3339", '{"as_of":"yesterday","revoked":[]}'],
	])("refuses %s", async (_name, body) => {
		docs.set("/revoked", { body, contentType: "application/json" });
		await expect(readRevocationList(`https://${host}/revoked`, plain)).rejects.toBeInstanceOf(StrictViolation);
	});
});

describe("readLicenseDocument", () => {
	it("verifies the digest", async () => {
		docs.set("/terms", { body: LICENSE_TEXT, contentType: "text/plain; charset=utf-8" });
		const doc = await readLicenseDocument({ uri: `https://${host}/terms`, uri_digest: sha256(LICENSE_TEXT) }, plain);
		expect(new TextDecoder().decode(doc.body)).toBe(LICENSE_TEXT);
		expect(doc.digest).toBe(sha256(LICENSE_TEXT));
		expect(doc.mediaType).toBe("text/plain");
	});

	it("refuses a digest mismatch", async () => {
		docs.set("/terms", { body: `${LICENSE_TEXT}Amended after the offer was signed.\n`, contentType: "text/plain" });
		await expect(
			readLicenseDocument({ uri: `https://${host}/terms`, uri_digest: sha256(LICENSE_TEXT) }, plain),
		).rejects.toBeInstanceOf(DigestMismatch);
	});

	it("refuses a uri without a digest before dialling", async () => {
		await expect(readLicenseDocument({ uri: `https://${host}/terms` }, plain)).rejects.toBeInstanceOf(StrictViolation);
	});

	it("reports a scheme it will not dial as unavailable", async () => {
		await expect(
			readLicenseDocument({ uri: "tdl:ai-terms/2026", uri_digest: sha256(LICENSE_TEXT) }, plain),
		).rejects.toBeInstanceOf(DirectoryUnavailable);
	});

	it("refuses a license with no uri", async () => {
		await expect(readLicenseDocument({ id: "CC-BY-4.0" }, plain)).rejects.toThrow(/no uri/);
	});
});

describe("checkStrict", () => {
	it("accepts a valid message and names a violation", () => {
		checkStrict("fora.v1.KeyRevocationList", { as_of: "2026-05-01T12:00:00Z", revoked: [] });
		try {
			checkStrict("fora.v1.KeyRevocationList", { revokedd: [] });
			expect.unreachable();
		} catch (err) {
			expect(err).toBeInstanceOf(StrictViolation);
			expect((err as StrictViolation).messageName).toBe("fora.v1.KeyRevocationList");
			expect((err as StrictViolation).violation).toContain("revokedd");
		}
	});

	it("refuses the lowerCamel spelling and reads null as absent", () => {
		expect(() => checkStrict("fora.v1.WellKnownManifest", { role: "ROLE_EXCHANGE", termsUri: "x" })).toThrow(
			StrictViolation,
		);
		checkStrict("fora.v1.WellKnownManifest", { role: "ROLE_EXCHANGE", endpoint: null });
	});

	it("checks a message the SDK does not bundle against the schema it is given", async () => {
		const schema = (
			await import("../../../gen/jsonschema/fora.v1.Quota.schema.strict.json", { with: { type: "json" } })
		).default;
		expect(() => checkStrict("fora.v1.Quota", { limit: "0" }, schema)).toThrow(StrictViolation);
		expect(() => checkStrict("fora.v1.Quota", {})).toThrow(/no strict schema/);
	});
});
