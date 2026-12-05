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
// The peer suite (trust.test.ts) drives every leg at a live test-CA peer
// (describeTrustLegs in tests/harness/peernet.ts), and the in-process cases
// (trust-keeps-guard.test.ts) drive every leg at a loopback origin. A leg added here is
// driven by both.
//
// Beside the legs: UNUSED_CA, a trust root no server presents, and HOST_FACES, the one
// table of the resolver faces that read a host another party named, as the corpus replays
// call them.

import { Agent, request } from "undici";
import { expect } from "vitest";

import { type ClientOptions, createClient } from "../../client/index.ts";
import type { FetchLike } from "../../resolvers/fetch.ts";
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
	WBA_DIRECTORY_PATH,
} from "../../resolvers/index.ts";
import { encodeBase64Url } from "../../src/base64url.ts";
import { WellKnownPath } from "../../src/wire.ts";
import { agentOf } from "./agent.ts";
import { Answer } from "./answers.ts";
import { namedKey, sha256Digest } from "./keys.ts";
import {
	ANCHOR_MS,
	iso,
	JWKS_PATH,
	jwks,
	jwksEntry,
	REVOCATION_PATH,
	revocations,
	signedDirectoryHeaders,
	wbaDirectory,
} from "./origin.ts";
import { type Leg, manifestAnswer, type Target } from "./peernet.ts";
import type { Peer } from "./peers.ts";

const LICENSE_TEXT = "the license terms";
const LICENSE_DIGEST = await sha256Digest(LICENSE_TEXT);

/** A key directory listing `key`, signed by it for the authority the peer is reached at. */
async function directory(peer: Peer): Promise<Answer> {
	const body = JSON.stringify(wbaDirectory([origin]));
	return Answer.bytes(body, 200, await signedDirectoryHeaders(peer.host, body));
}

const origin = await namedKey("trust-legs-origin");
const key = { x: encodeBase64Url(origin.pub), tp: origin.thumbprint, rawPub: origin.pub };

const agent = agentOf(await namedKey("agent"));

/** A client of `target`: signing as the agent, routing an offer's Exchange to `target`, and
 * trusting what `trust` names. */
function client(target: Target, trust: TrustOptions) {
	const options: ClientOptions = {
		requester: agent.requester,
		signer: agent.signer,
		agentPublicKey: agent.keys.public,
		signatureAgent: agent.directoryUrl,
		endpointResolver: { resolveEndpoint: async () => target.url },
		...trust,
	};
	return createClient(target.url, options);
}

/** A Connect unary answer of `message`, served for an RPC. */
const rpc = (message: Record<string, unknown>): Answer => Answer.json({ ver: "1.0", ...message });

/** The legs the resolver tier builds for itself. */
const RESOLVER_LEGS: readonly Leg[] = [
	{
		name: "createGuardedFetch",
		path: "/doc",
		answer: () => Answer.bytes("served"),
		drive: (target, trust) => createGuardedFetch(trust)(`${target.url}/doc`).then((r) => r.text()),
		accepted: (value) => expect(value).toBe("served"),
	},
	{
		name: "ssrfGuard, under the caller's own Agent",
		path: "/doc",
		answer: () => Answer.bytes("served"),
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
		path: WellKnownPath,
		answer: manifestAnswer,
		drive: (target, trust) => readManifest(target.host, trust),
		accepted: (value, peer) => expect(value).toMatchObject({ message: { endpoint: peer.url } }),
	},
	{
		name: "readWBADirectory",
		path: WBA_DIRECTORY_PATH,
		answer: (peer) => directory(peer),
		drive: (target, trust) => readWBADirectory(target.host, { ...trust, now: () => ANCHOR_MS }),
		accepted: (value) => expect(value).toMatchObject({ message: { keys: [{ x: key.x }] } }),
	},
	{
		name: "readRevocationList",
		path: REVOCATION_PATH,
		answer: () => Answer.json(revocations(iso(ANCHOR_MS), [key.tp])),
		drive: (target, trust) => readRevocationList(`${target.url}${REVOCATION_PATH}`, trust),
		accepted: (value) => expect(value).toMatchObject({ message: { revoked: [key.tp] } }),
	},
	{
		name: "readLicenseDocument",
		path: "/terms",
		answer: () => Answer.bytes(LICENSE_TEXT, 200, { "content-type": "text/plain" }),
		drive: (target, trust) => readLicenseDocument({ uri: `${target.url}/terms`, uri_digest: LICENSE_DIGEST }, trust),
		accepted: (value) => expect(value).toMatchObject({ digest: LICENSE_DIGEST }),
	},
	{
		name: "createWBAKeyResolver",
		path: WBA_DIRECTORY_PATH,
		answer: (peer) => directory(peer),
		drive: (target, trust) => createWBAKeyResolver({ ...trust, now: () => ANCHOR_MS }).resolve(key.tp, target.url),
		accepted: (value) => expect(value).toEqual(key.rawPub),
	},
	{
		name: "createWellKnownKeyResolver",
		path: JWKS_PATH,
		answer: () => Answer.json(jwks([jwksEntry("k1", key.x)])),
		drive: (target, trust) => createWellKnownKeyResolver(`${target.url}${JWKS_PATH}`, trust).resolve("k1"),
		unguarded: true,
		accepted: (value) => expect(value).toEqual(key.rawPub),
	},
	{
		name: "createWellKnownEndpointResolver",
		path: WellKnownPath,
		answer: manifestAnswer,
		drive: (target, trust) => createWellKnownEndpointResolver(trust).resolveEndpoint(target.host),
		accepted: (value, peer) => expect(value).toBe(peer.url),
	},
	{
		name: "createWellKnownRequirementsReader",
		path: WellKnownPath,
		answer: manifestAnswer,
		drive: (target, trust) => createWellKnownRequirementsReader(trust).resolveRegistrationRequirements(target.host),
		accepted: (value) => expect(value).toMatchObject({ termsDigest: undefined, verdict: "not_published" }),
	},
	{
		name: "createWBAOfferDirectoryFetch",
		path: WBA_DIRECTORY_PATH,
		answer: (peer) => directory(peer),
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
		path: WellKnownPath,
		answer: (peer: Peer, path: string): Answer | Promise<Answer> =>
			path === WellKnownPath ? manifestAnswer(peer) : rpc({ billing_ref: "acct-1" }),
		drive: (target, trust) => client(target, trust).register({ exchange: target.host }),
		accepted: (value) => expect(value).toMatchObject({ billing_ref: "acct-1" }),
	},
	{
		name: "the client's delivery fetch",
		path: "/content/a",
		answer: () => Answer.bytes("delivered", 200, { "content-type": "text/plain" }),
		drive: (target, trust) => client(target, trust).fetch(`${target.url}/content/a`),
		accepted: (value) => expect(new TextDecoder().decode((value as { body: Uint8Array }).body)).toBe("delivered"),
	},
];

/** Every leg the SDK builds that takes the trust parameter. */
export const TRUST_LEGS: readonly Leg[] = [...RESOLVER_LEGS, ...CLIENT_LEGS];

/** A well-formed root that no server presents: the `ca` of a leg that must refuse, or must
 * never be used, before any handshake. Only its certificate is kept; its key was discarded. */
export const UNUSED_CA = `-----BEGIN CERTIFICATE-----
MIIBvjCCAWWgAwIBAgIUBSal3FqT6isDk/IkQYpVcIBt23IwCgYIKoZIzj0EAwIw
NDEyMDAGA1UEAwwpRk9SQSBTREsgdGVzdCByb290LCBubyBzZXJ2ZXIgcHJlc2Vu
dHMgaXQwIBcNMjYxMTI5MjMzOTU5WhgPMjEyNjExMDUyMzM5NTlaMDQxMjAwBgNV
BAMMKUZPUkEgU0RLIHRlc3Qgcm9vdCwgbm8gc2VydmVyIHByZXNlbnRzIGl0MFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETz+8yXu4ic9TxUZ3YRP9UzyGOfaB35S5
aMW+3HVhOcg9VfzpzTEEhBT0KhlNRLGRaF8JWlDO/iETWM1kY/2CSqNTMFEwHQYD
VR0OBBYEFMleu1CK+dbI/FE4KeIvNnP4/sbIMB8GA1UdIwQYMBaAFMleu1CK+dbI
/FE4KeIvNnP4/sbIMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIg
ExmQWXEmUJbj2VL1X7bEQB+8C8XF+U5Fz8C2hwo+EOICIDTssHP06B/H52z2GaBr
ugOvDSerQL0zU5E7bnxsh20m
-----END CERTIFICATE-----
`;

/** The options a corpus row may set on a host face: a fetch (the SDK's own client's, for a
 * control row), the deprecated scheme or port, an allow overlay. Each face reads the ones it
 * takes; a row that sets none calls the face as a caller supplying nothing does. */
export interface FaceOptions {
	fetch?: FetchLike;
	scheme?: string;
	port?: string;
	allow?: (host: string) => boolean;
}

/** Each face that reads a host another party named, by the name the Go corpora give it
 * (resolver-default-vectors.json and deprecated-option-vectors.json), called for `host`
 * through the Node entry with the options a row sets. */
export const HOST_FACES: Readonly<Record<string, (host: string, opts: FaceOptions) => Promise<unknown>>> = {
	manifest_reader: (host, opts) => readManifest(host, opts),
	wba_directory_reader: (host, opts) => readWBADirectory(host, opts),
	wellknown_endpoint_resolver: (host, opts) => createWellKnownEndpointResolver(opts).resolveEndpoint(host),
	registration_requirements_reader: (host, opts) =>
		createWellKnownRequirementsReader(opts).resolveRegistrationRequirements(host),
	offer_directory_fetch: (host, opts) => createWBAOfferDirectoryFetch(opts)(host),
};
