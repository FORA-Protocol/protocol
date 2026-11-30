// Every leg the SDK builds that takes the trust parameter, listed once.
//
// Each transport the Node entry builds, and each leg the client builds, trusts Node's
// default store or exactly the roots its `ca` parameter names. TRUST_LEGS lists them,
// each driven through its public face:
//
// - createGuardedFetch(trust): the guarded fetch factory;
// - ssrfGuard(trust): the guarded connector, under the caller's own undici Agent;
// - readManifest, readWBADirectory, readRevocationList and readLicenseDocument: a
//   createGuardedFetch built for the read;
// - createWBAKeyResolver: the shared guarded transport, or one of its own for its roots;
// - createWellKnownKeyResolver: the unguarded transport for a fixed, operator-chosen URL;
// - createWellKnownEndpointResolver, createWellKnownRequirementsReader and
//   createWBAOfferDirectoryFetch: a createGuardedFetch built once per face;
// - the legs the client's resolve() builds, each driven through a verb: the home send
//   (createUnarySend, unguarded), with discover, to the configured base URL; the guarded
//   send (createUnarySend, guarded), with reportUsage, to the endpoint the offer's
//   Exchange advertises; the default registration-requirements reader
//   (createWellKnownRequirementsReader), with register, which reads the Exchange's
//   manifest before it sends anything; and the delivery fetch (guarded), with fetch, to a
//   signed delivery URL. The endpoint resolver is injected: the client builds none of its
//   own.
//
// The peer suite (trust.peer.test.ts) drives every leg at a live test-CA peer
// (describeTrustLegs in tests/peernet.ts), and the in-process cases
// (trust-keeps-guard.test.ts) drive every leg at a loopback origin. A leg added here is
// driven by both.

import { createHash } from "node:crypto";

import { Agent, request } from "undici";
import { expect } from "vitest";

import { type ClientOptions, createClient } from "../client/index.ts";
import {
	createGuardedFetch,
	createWBAKeyResolver,
	createWBAOfferDirectoryFetch,
	createWellKnownEndpointResolver,
	createWellKnownKeyResolver,
	createWellKnownRequirementsReader,
	readLicenseDocument,
	readManifest,
	readRevocationList,
	readWBADirectory,
	ssrfGuard,
	type TrustOptions,
} from "../resolvers/index.ts";
import { JSON_TYPE, type Leg, manifestAnswer, type Peer, type PeerAnswer, type Target } from "./peernet.ts";
import {
	ANCHOR_MS,
	activeJwk,
	iso,
	JWKS_PATH,
	jwksEntry,
	jwksKeyDocJson,
	MANIFEST_PATH,
	makeKey,
	REVOCATION_PATH,
	revocationJson,
	signedDirectoryHeaders,
	type TestKey,
	WBA_DIR_PATH,
	wbaFileJson,
} from "./resolvers-harness.ts";

const LICENSE_TEXT = "the license terms";
const LICENSE_DIGEST = `sha256:${createHash("sha256").update(LICENSE_TEXT).digest("hex")}`;

/** A key directory listing `key`, signed by it for the authority the peer is reached at. */
async function directory(peer: Peer, key: TestKey): Promise<PeerAnswer> {
	const body = wbaFileJson([activeJwk(key.x)]);
	return { status: 200, body, headers: await signedDirectoryHeaders(peer.host, body) };
}

const key = await makeKey();

const REQUESTER = { id: "agent-1", domain: "agent.example", type: "REQUESTER_TYPE_AGENT" };

const agent = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;

/** A client of `target`: signing as the agent, routing an offer's Exchange to `target`, and
 * trusting what `trust` names. */
function client(target: Target, trust: TrustOptions) {
	const options: ClientOptions = {
		requester: REQUESTER,
		signer: { privKey: agent.privateKey, keyid: "agent-key" },
		agentPublicKey: agent.publicKey,
		signatureAgent: "https://agent.example",
		endpointResolver: { resolveEndpoint: async () => target.url },
		...trust,
	};
	return createClient(target.url, options);
}

/** A Connect unary answer of `message`, served for an RPC. */
const rpc = (message: Record<string, unknown>): PeerAnswer => ({
	status: 200,
	body: JSON.stringify({ ver: "1.0", ...message }),
	headers: JSON_TYPE,
});

/** The legs the resolver tier builds for itself. */
const RESOLVER_LEGS: readonly Leg[] = [
	{
		name: "createGuardedFetch",
		path: "/doc",
		answer: () => ({ status: 200, body: "served" }),
		drive: (target, trust) => createGuardedFetch(trust)(`${target.url}/doc`).then((r) => r.text()),
		accepted: (value) => expect(value).toBe("served"),
	},
	{
		name: "ssrfGuard, under the caller's own Agent",
		path: "/doc",
		answer: () => ({ status: 200, body: "served" }),
		drive: async (target, trust) => {
			const dispatcher = new Agent({ connect: ssrfGuard(trust) });
			try {
				return await (await request(`${target.url}/doc`, { dispatcher })).body.text();
			} finally {
				await dispatcher.close();
			}
		},
		accepted: (value) => expect(value).toBe("served"),
	},
	{
		name: "readManifest",
		path: MANIFEST_PATH,
		answer: manifestAnswer,
		drive: (target, trust) => readManifest(target.host, trust),
		accepted: (value, peer) => expect(value).toMatchObject({ message: { endpoint: peer.url } }),
	},
	{
		name: "readWBADirectory",
		path: WBA_DIR_PATH,
		answer: (peer) => directory(peer, key),
		drive: (target, trust) => readWBADirectory(target.host, { ...trust, now: () => ANCHOR_MS }),
		accepted: (value) => expect(value).toMatchObject({ message: { keys: [{ x: key.x }] } }),
	},
	{
		name: "readRevocationList",
		path: REVOCATION_PATH,
		answer: () => ({ status: 200, body: revocationJson(iso(ANCHOR_MS), [key.tp]), headers: JSON_TYPE }),
		drive: (target, trust) => readRevocationList(`${target.url}${REVOCATION_PATH}`, trust),
		accepted: (value) => expect(value).toMatchObject({ message: { revoked: [key.tp] } }),
	},
	{
		name: "readLicenseDocument",
		path: "/terms",
		answer: () => ({ status: 200, body: LICENSE_TEXT, headers: { "content-type": "text/plain" } }),
		drive: (target, trust) => readLicenseDocument({ uri: `${target.url}/terms`, uri_digest: LICENSE_DIGEST }, trust),
		accepted: (value) => expect(value).toMatchObject({ digest: LICENSE_DIGEST }),
	},
	{
		name: "createWBAKeyResolver",
		path: WBA_DIR_PATH,
		answer: (peer) => directory(peer, key),
		drive: (target, trust) => createWBAKeyResolver({ ...trust, now: () => ANCHOR_MS }).resolve(key.tp, target.url),
		accepted: (value) => expect(value).toEqual(key.rawPub),
	},
	{
		name: "createWellKnownKeyResolver",
		path: JWKS_PATH,
		answer: () => ({ status: 200, body: jwksKeyDocJson([jwksEntry("k1", key.x)]), headers: JSON_TYPE }),
		drive: (target, trust) => createWellKnownKeyResolver(`${target.url}${JWKS_PATH}`, trust).resolve("k1"),
		unguarded: true,
		accepted: (value) => expect(value).toEqual(key.rawPub),
	},
	{
		name: "createWellKnownEndpointResolver",
		path: MANIFEST_PATH,
		answer: manifestAnswer,
		drive: (target, trust) => createWellKnownEndpointResolver(trust).resolveEndpoint(target.host),
		accepted: (value, peer) => expect(value).toBe(peer.url),
	},
	{
		name: "createWellKnownRequirementsReader",
		path: MANIFEST_PATH,
		answer: manifestAnswer,
		drive: (target, trust) => createWellKnownRequirementsReader(trust).resolveRegistrationRequirements(target.host),
		accepted: (value) => expect(value).toMatchObject({ termsDigest: undefined, verdict: "not_published" }),
	},
	{
		name: "createWBAOfferDirectoryFetch",
		path: WBA_DIR_PATH,
		answer: (peer) => directory(peer, key),
		drive: (target, trust) =>
			// The domain carries the peer's port, as an offer's domain does.
			createWBAOfferDirectoryFetch({ ...trust, now: () => ANCHOR_MS })(new URL(target.url).host),
		soft: true,
		accepted: (value) => expect(value).toMatchObject({ keys: [{ x: key.x }] }),
	},
];

/** The legs the client builds. */
const CLIENT_LEGS: readonly Leg[] = [
	{
		name: "the client's home send",
		path: "/fora.v1.ExchangeService/DiscoverResources",
		answer: (peer) => rpc({ exchange: peer.name }),
		drive: (target, trust) =>
			client(target, trust).discover({ exchange: target.name, uris: ["https://site.example/a"] }),
		unguarded: true,
		accepted: (value, peer) => expect(value).toMatchObject({ exchange: peer.name, groups: [] }),
	},
	{
		name: "the client's guarded send",
		path: "/fora.v1.ExchangeService/ReportUsage",
		answer: () => rpc({ report_id: "r-1" }),
		drive: (target, trust) => client(target, trust).reportUsage({ exchange: target.host, transaction_id: "t-1" }),
		accepted: (value) => expect(value).toMatchObject({ report_id: "r-1" }),
	},
	{
		name: "the client's default registration-requirements reader",
		path: MANIFEST_PATH,
		answer: (peer: Peer, path: string) =>
			path === MANIFEST_PATH ? manifestAnswer(peer) : rpc({ billing_ref: "acct-1" }),
		drive: (target, trust) => client(target, trust).register({ exchange: target.host }),
		accepted: (value) => expect(value).toMatchObject({ billing_ref: "acct-1" }),
	},
	{
		name: "the client's delivery fetch",
		path: "/content/a",
		answer: () => ({ status: 200, body: "delivered", headers: { "content-type": "text/plain" } }),
		drive: (target, trust) => client(target, trust).fetch(`${target.url}/content/a`),
		accepted: (value) => expect(new TextDecoder().decode((value as { body: Uint8Array }).body)).toBe("delivered"),
	},
];

/** Every leg the SDK builds that takes the trust parameter. */
export const TRUST_LEGS: readonly Leg[] = [...RESOLVER_LEGS, ...CLIENT_LEGS];
