// The resolver tier's trust parameter, against a live test-CA peer (tests/peernet.ts).
//
// Every transport the Node entry builds trusts Node's default store, or exactly the roots
// its `ca` parameter names. These are the transports the tier builds for itself, each
// driven through its public face:
//
// - guardedFetchFromEnv(trust): the guarded fetch factory;
// - ssrfGuard(trust): the guarded connector, under the caller's own undici Agent;
// - readManifest, readWBADirectory, readRevocationList and readLicenseDocument: a
//   guardedFetchFromEnv built for the read;
// - createWBAKeyResolver: guardedFetchFor, a guarded transport of its own when `ca` is set;
// - createWellKnownKeyResolver: defaultFetchFor, the unguarded transport for a fixed,
//   operator-chosen URL;
// - createWellKnownEndpointResolver, createWellKnownRequirementsReader and
//   createWBAOfferDirectoryFetch: a guardedFetchFromEnv built once per face.
//
// Each leg refuses the peer without `ca` (the certificate check fails, and no request
// arrives) and reaches it with `ca` set to the run's test CA.

import { createHash } from "node:crypto";

import { Agent, request } from "undici";
import { expect } from "vitest";

import {
	createWBAKeyResolver,
	createWBAOfferDirectoryFetch,
	createWellKnownEndpointResolver,
	createWellKnownKeyResolver,
	createWellKnownRequirementsReader,
	guardedFetchFromEnv,
	readLicenseDocument,
	readManifest,
	readRevocationList,
	readWBADirectory,
	ssrfGuard,
} from "../resolvers/index.ts";
import { describeTrustLegs, type Peer, type PeerAnswer } from "./peernet.ts";
import {
	ANCHOR_MS,
	activeJwk,
	iso,
	JWKS_PATH,
	jwksEntry,
	jwksKeyDocJson,
	MANIFEST_PATH,
	makeKey,
	manifestJson,
	REVOCATION_PATH,
	revocationJson,
	signedDirectoryHeaders,
	type TestKey,
	WBA_DIR_PATH,
	wbaFileJson,
} from "./resolvers-harness.ts";

/** The trust parameter as a face's options take it: present only when set. */
const trust = (ca: string | undefined) => (ca === undefined ? {} : { ca });

const JSON_TYPE = { "content-type": "application/json" };
const LICENSE_TEXT = "the license terms";
const LICENSE_DIGEST = `sha256:${createHash("sha256").update(LICENSE_TEXT).digest("hex")}`;

/** The manifest of an Exchange whose endpoint is the peer itself. */
const manifest = (peer: Peer): PeerAnswer => ({ status: 200, body: manifestJson(peer.url), headers: JSON_TYPE });

/** A key directory listing `key`, signed by it for the authority the peer is reached at. */
async function directory(peer: Peer, key: TestKey): Promise<PeerAnswer> {
	const body = wbaFileJson([activeJwk(key.x)]);
	return { status: 200, body, headers: await signedDirectoryHeaders(peer.host, body) };
}

const key = await makeKey();

describeTrustLegs([
	{
		name: "guardedFetchFromEnv",
		path: "/doc",
		answer: () => ({ status: 200, body: "served" }),
		run: (peer, ca) => guardedFetchFromEnv(trust(ca))(`${peer.url}/doc`).then((r) => r.text()),
		accepted: (value) => expect(value).toBe("served"),
	},
	{
		name: "ssrfGuard, under the caller's own Agent",
		path: "/doc",
		answer: () => ({ status: 200, body: "served" }),
		run: async (peer, ca) => {
			const dispatcher = new Agent({ connect: ssrfGuard(trust(ca)) });
			try {
				return await (await request(`${peer.url}/doc`, { dispatcher })).body.text();
			} finally {
				await dispatcher.close();
			}
		},
		accepted: (value) => expect(value).toBe("served"),
	},
	{
		name: "readManifest",
		path: MANIFEST_PATH,
		answer: manifest,
		run: (peer, ca) => readManifest(peer.host, trust(ca)),
		accepted: (value, peer) => expect(value).toMatchObject({ message: { endpoint: peer.url } }),
	},
	{
		name: "readWBADirectory",
		path: WBA_DIR_PATH,
		answer: (peer) => directory(peer, key),
		run: (peer, ca) => readWBADirectory(peer.host, { ...trust(ca), now: () => ANCHOR_MS }),
		accepted: (value) => expect(value).toMatchObject({ message: { keys: [{ x: key.x }] } }),
	},
	{
		name: "readRevocationList",
		path: REVOCATION_PATH,
		answer: () => ({ status: 200, body: revocationJson(iso(ANCHOR_MS), [key.tp]), headers: JSON_TYPE }),
		run: (peer, ca) => readRevocationList(`${peer.url}${REVOCATION_PATH}`, trust(ca)),
		accepted: (value) => expect(value).toMatchObject({ message: { revoked: [key.tp] } }),
	},
	{
		name: "readLicenseDocument",
		path: "/terms",
		answer: () => ({ status: 200, body: LICENSE_TEXT, headers: { "content-type": "text/plain" } }),
		run: (peer, ca) => readLicenseDocument({ uri: `${peer.url}/terms`, uri_digest: LICENSE_DIGEST }, trust(ca)),
		accepted: (value) => expect(value).toMatchObject({ digest: LICENSE_DIGEST }),
	},
	{
		name: "createWBAKeyResolver",
		path: WBA_DIR_PATH,
		answer: (peer) => directory(peer, key),
		run: (peer, ca) => createWBAKeyResolver({ ...trust(ca), now: () => ANCHOR_MS }).resolve(key.tp, peer.url),
		accepted: (value) => expect(value).toEqual(key.rawPub),
	},
	{
		name: "createWellKnownKeyResolver",
		path: JWKS_PATH,
		answer: () => ({ status: 200, body: jwksKeyDocJson([jwksEntry("k1", key.x)]), headers: JSON_TYPE }),
		run: (peer, ca) => createWellKnownKeyResolver(`${peer.url}${JWKS_PATH}`, trust(ca)).resolve("k1"),
		accepted: (value) => expect(value).toEqual(key.rawPub),
	},
	{
		name: "createWellKnownEndpointResolver",
		path: MANIFEST_PATH,
		answer: manifest,
		run: (peer, ca) => createWellKnownEndpointResolver(trust(ca)).resolveEndpoint(peer.host),
		accepted: (value, peer) => expect(value).toBe(peer.url),
	},
	{
		name: "createWellKnownRequirementsReader",
		// The reader takes a bare domain, with no port, so it dials only 443.
		port: 443,
		path: MANIFEST_PATH,
		answer: manifest,
		run: (peer, ca) => createWellKnownRequirementsReader(trust(ca)).resolveRegistrationRequirements(peer.host),
		accepted: (value) => expect(value).toMatchObject({ termsDigest: undefined, verdict: "not_published" }),
	},
	{
		name: "createWBAOfferDirectoryFetch",
		path: WBA_DIR_PATH,
		answer: (peer) => directory(peer, key),
		run: (peer, ca) =>
			createWBAOfferDirectoryFetch({ ...trust(ca), port: new URL(peer.url).port, now: () => ANCHOR_MS })(
				new URL(peer.url).hostname,
			),
		soft: true,
		accepted: (value) => expect(value).toMatchObject({ keys: [{ x: key.x }] }),
	},
]);
