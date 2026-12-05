// The edge resolvers entry (package export "./resolvers/edge") reads through the fetch a
// runtime passes, here a user's own fetch pointed at a peer, and carries none of the Node
// entry's transports. The Node entry ("./resolvers") is the same surface with the transport
// defaulted, and passes an injected fetch through unchanged.

import { describe } from "vitest";
import * as edge from "../resolvers/edge.ts";
import * as node from "../resolvers/index.ts";
import { WellKnownPath } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { sha256Digest } from "./harness/keys.ts";
import { manifest } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

const LICENSE_TEXT = "Licensed for retrieval-augmented answers, attribution required.\n";

describe("the edge resolvers entry", () => {
	test("reads a manifest through the injected fetch", async ({ origin, ownClient }) => {
		origin.manifest(manifest(`${origin.url}/rpc`));
		const doc = await edge.readManifest(origin.host, { fetch: ownClient(origin).fetch });
		expect(doc.message.endpoint).toBe(`${origin.url}/rpc`);
		expect(origin.requests.map((r) => r.path)).toEqual([WellKnownPath]);
	});

	test("names a missing document and a refused redirect on both entries, each still an unavailable document", () => {
		for (const entry of [edge, node]) {
			const notFound = new entry.DocumentNotFound("status 404 for https://exchange.fora.test/d");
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

	test("refuses a manifest the injected fetch serves under the wrong media type", async ({ origin, ownClient }) => {
		origin.manifest(Answer.json(manifest(`${origin.url}/rpc`), 200, { "content-type": "text/plain" }));
		await expect(edge.readManifest(origin.host, { fetch: ownClient(origin).fetch })).rejects.toBeInstanceOf(
			edge.MediaTypeRefused,
		);
		expect(origin.requests, "the manifest was read").toHaveLength(1);
	});

	test("verifies a license document's digest with WebCrypto, and refuses bytes that do not match it", async ({
		origin,
		ownClient,
	}) => {
		origin.route("/terms", Answer.bytes(LICENSE_TEXT));
		const uri = origin.urlFor("/terms");
		const { fetch } = ownClient(origin);
		const ok = await edge.readLicenseDocument({ uri, uri_digest: await sha256Digest(LICENSE_TEXT) }, { fetch });
		expect(ok.digest).toBe(await sha256Digest(LICENSE_TEXT));
		await expect(
			edge.readLicenseDocument({ uri, uri_digest: await sha256Digest(`${LICENSE_TEXT}tampered`) }, { fetch }),
		).rejects.toBeInstanceOf(edge.DigestMismatch);
	});

	test("resolves an Exchange endpoint through the injected fetch, and reports an outage when it fails", async ({
		origin,
		peers,
		ownClient,
	}) => {
		origin.manifest(manifest(`${origin.url}/rpc`));
		const unknown = await peers("exchange-b"); // serves no manifest
		const resolver = edge.createWellKnownEndpointResolver({ fetch: ownClient(origin).fetch });
		expect(await resolver.resolveEndpoint(origin.host)).toBe(`${origin.url}/rpc`);
		await expect(resolver.resolveEndpoint(unknown.host)).rejects.toBeInstanceOf(edge.DirectoryUnavailable);
		expect(unknown.requests, "the unknown host was asked").toHaveLength(1);
	});

	test("exports none of the Node entry's transports", () => {
		for (const name of ["createGuardedFetch", "guardedFetchFromEnv", "ssrfGuard", "SsrfBlockedError"]) {
			expect(name in edge, name).toBe(false);
			expect(name in node, name).toBe(true);
		}
	});
});

describe("the Node resolvers entry", () => {
	test("passes an injected fetch through to the edge-safe reader", async ({ origin, ownClient }) => {
		origin.manifest(manifest(`${origin.url}/rpc`));
		const doc = await node.readManifest(origin.host, { fetch: ownClient(origin).fetch });
		expect(doc.message.role).toBe("ROLE_EXCHANGE");
		expect(origin.requests.map((r) => r.path)).toEqual([WellKnownPath]);
	});
});
