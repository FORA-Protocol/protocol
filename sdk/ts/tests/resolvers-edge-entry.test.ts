// The edge resolvers entry (package export "./resolvers/edge") reads through the fetch a
// runtime passes, answered with plain WHATWG Responses as a Workers or Deno fetch answers,
// and carries none of the Node entry's transports. The Node entry ("./resolvers") is the
// same surface with the transport defaulted, and passes an injected fetch through
// unchanged.

import { describe, expect, it } from "vitest";
import * as edge from "../resolvers/edge.ts";
import * as node from "../resolvers/index.ts";
import { WellKnownPath } from "../src/wire.ts";
import { EXCHANGE_HOST, EXCHANGE_URL } from "./harness/client.ts";
import { sha256Digest } from "./harness/keys.ts";
import { fetchServing } from "./harness/loopback.ts";
import { manifestJson } from "./harness/origin.ts";

const MANIFEST = manifestJson(`${EXCHANGE_URL}/rpc`);
const MANIFEST_URL = `${EXCHANGE_URL}${WellKnownPath}`;
const LICENSE_TEXT = "Licensed for retrieval-augmented answers, attribution required.\n";

describe("the edge resolvers entry", () => {
	it("reads a manifest through the injected fetch", async () => {
		const { fetch, seen } = fetchServing({
			[MANIFEST_URL]: { body: MANIFEST, headers: { "content-type": "application/json" } },
		});
		const doc = await edge.readManifest(EXCHANGE_HOST, { fetch });
		expect(doc.message.endpoint).toBe(`${EXCHANGE_URL}/rpc`);
		expect(seen).toEqual([MANIFEST_URL]);
	});

	it("names a missing document and a refused redirect on both entries, each still an unavailable document", () => {
		for (const entry of [edge, node]) {
			const notFound = new entry.DocumentNotFound(`status 404 for ${EXCHANGE_URL}/d`);
			const refused = new entry.RedirectRefused("a key directory is never fetched through a redirect");
			expect(notFound).toBeInstanceOf(edge.DirectoryUnavailable);
			expect(refused).toBeInstanceOf(edge.DirectoryUnavailable);
			expect(notFound).not.toBeInstanceOf(edge.RedirectRefused);
			expect(refused).not.toBeInstanceOf(edge.DocumentNotFound);
			expect(notFound).not.toBeInstanceOf(edge.UnknownKey);
			expect(refused).not.toBeInstanceOf(edge.UnknownKey);
			expect([notFound.name, refused.name]).toEqual(["DocumentNotFound", "RedirectRefused"]);
		}
		expect(node.DocumentNotFound).toBe(edge.DocumentNotFound);
		expect(node.RedirectRefused).toBe(edge.RedirectRefused);
	});

	it("refuses a manifest the injected fetch serves under the wrong media type", async () => {
		const { fetch } = fetchServing({
			[MANIFEST_URL]: { body: MANIFEST, headers: { "content-type": "text/plain" } },
		});
		await expect(edge.readManifest(EXCHANGE_HOST, { fetch })).rejects.toBeInstanceOf(edge.MediaTypeRefused);
	});

	it("verifies a license document's digest with WebCrypto, and refuses bytes that do not match it", async () => {
		const uri = "https://publisher.example/terms";
		const { fetch } = fetchServing({ [uri]: { body: LICENSE_TEXT } });
		const ok = await edge.readLicenseDocument({ uri, uri_digest: await sha256Digest(LICENSE_TEXT) }, { fetch });
		expect(ok.digest).toBe(await sha256Digest(LICENSE_TEXT));
		await expect(
			edge.readLicenseDocument({ uri, uri_digest: await sha256Digest(`${LICENSE_TEXT}tampered`) }, { fetch }),
		).rejects.toBeInstanceOf(edge.DigestMismatch);
	});

	it("resolves an Exchange endpoint through the injected fetch, and reports an outage when it fails", async () => {
		const { fetch } = fetchServing({
			[MANIFEST_URL]: { body: MANIFEST, headers: { "content-type": "application/json" } },
		});
		expect(await edge.createWellKnownEndpointResolver({ fetch }).resolveEndpoint(EXCHANGE_HOST)).toBe(
			`${EXCHANGE_URL}/rpc`,
		);
		await expect(
			edge.createWellKnownEndpointResolver({ fetch }).resolveEndpoint("unknown.example"),
		).rejects.toBeInstanceOf(edge.DirectoryUnavailable);
	});

	it("exports none of the Node entry's transports", () => {
		for (const name of ["guardedFetchFromEnv", "ssrfGuard", "SsrfBlockedError"]) {
			expect(name in edge, name).toBe(false);
			expect(name in node, name).toBe(true);
		}
	});
});

describe("the Node resolvers entry", () => {
	it("passes an injected fetch through to the edge-safe reader", async () => {
		const { fetch, seen } = fetchServing({
			[MANIFEST_URL]: { body: MANIFEST, headers: { "content-type": "application/json" } },
		});
		const doc = await node.readManifest(EXCHANGE_HOST, { fetch });
		expect(doc.message.role).toBe("ROLE_EXCHANGE");
		expect(seen).toEqual([MANIFEST_URL]);
	});
});
