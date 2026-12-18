// Identity helpers: mint a fresh agent — a key, the WBA directory publishing it, the
// response signatures that directory is served with, and a signer that signs as it — and
// show a verifier accepts it.
//
// The verifier side is the SDK's own: verifyRequestServer resolves each signature's key
// through the WBA resolver, in the directory the signature's covered Signature-Agent
// member names (served by an origin peer, signed by the keys it lists and under the profile's
// media type).

import { exportRawPublicKey, thumbprint } from "@fora-protocol/sdk-l1/thumbprint";
import { describe } from "vitest";
import { parseWire } from "../../../gen/ts/wire/base.ts";
import { WBAFileSchema } from "../../../gen/ts/wire/schemas.ts";
import {
	DEFAULT_KEY_VALIDITY_MS,
	type DirectoryResponseSigner,
	directoryDocument,
	generateKey,
	signingTransportFor,
	verifyDirectoryResponse,
	type WBAFile,
} from "../core/identity.ts";
import { createWBAKeyResolver } from "../resolvers/index.ts";
import { WBA_DIRECTORY_PATH } from "../resolvers/wba.ts";
import { utf8Bytes } from "../src/base64url.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { endpointAt } from "./harness/client.ts";
import { b64urlToBytes } from "./harness/keys.ts";
import { type Origin, signedDirectoryHeaders } from "./harness/origin.ts";
import { serverVerdict } from "./harness/signed-peer.ts";
import { expect, test } from "./harness/test.ts";

const AUTHORITY = "agent.fora.test";

/** One served directory: the document, signed by `signers` for `authority`, in a window
 * around `wallMs`. */
async function served(
	doc: WBAFile,
	signers: DirectoryResponseSigner[],
	authority: string,
	wallMs: number,
): Promise<{ body: string; headers: Record<string, string> }> {
	const body = JSON.stringify(doc);
	const created = Math.floor(wallMs / 1000) - 60;
	const headers = await signedDirectoryHeaders(authority, body, signers, { created, expires: created + 3600 });
	return { body, headers };
}

/** Makes `origin` serve `doc`, signed by `signers` for the origin's own authority. */
async function serves(origin: Origin, doc: WBAFile, signers: DirectoryResponseSigner[], wallMs: number) {
	const { body, headers } = await served(doc, signers, origin.host, wallMs);
	origin.route(WBA_DIRECTORY_PATH, Answer.bytes(body, 200, headers));
}

/** A verifier that resolves the caller's key from the directory its signature names, which
 * `origin` serves. */
async function verifies(
	origin: Origin,
	req: { url: string; body: Uint8Array<ArrayBuffer>; headers: Record<string, string> },
): Promise<boolean> {
	const resolver = createWBAKeyResolver({ ca: origin.trust });
	const verdict = await serverVerdict(req, {
		resolve: async (keyid, directory) => {
			const key = await resolver.resolve(keyid, directory);
			return key === undefined ? undefined : new Uint8Array(key);
		},
	});
	return verdict.valid;
}

describe("identity helpers", () => {
	test("mint a fresh agent whose signed request a directory-resolving verifier accepts", async ({
		peer,
		origin,
		ownClient,
		keys,
		clock,
	}) => {
		const wallMs = clock().wall();
		const { keyPair, thumbprint: keyid } = await generateKey();
		const raw = await exportRawPublicKey(keyPair.publicKey);
		expect(keyid).toBe(await thumbprint(raw));

		const document = await directoryDocument([keyPair.publicKey]);
		await serves(origin, document, [{ privKey: keyPair.privateKey, keyid }], wallMs);

		const signing = await signingTransportFor(keyPair, origin.url, ownClient(peer).outbound);
		const url = peer.urlFor("/fora.v1.ExchangeService/GetAccountStatus");
		const body = utf8Bytes(JSON.stringify({ exchange: peer.host }));
		await signing(url, { method: "POST", body });

		const out = peer.only().fields();
		expect(out["signature-agent"]).toBe(`sig1="${origin.url}/.well-known/http-message-signatures-directory"`);
		expect(out["signature-input"]).toContain(`keyid="${keyid}"`);
		expect(await verifies(origin, { url, body, headers: out })).toBe(true);

		// A directory that does not publish the key: the same request no longer verifies.
		const stranger = await keys("stranger");
		await serves(
			origin,
			await directoryDocument([stranger.keyPair.publicKey]),
			[{ privKey: stranger.keyPair.privateKey, keyid: stranger.thumbprint }],
			wallMs,
		);
		expect(await verifies(origin, { url, body, headers: out })).toBe(false);

		// A directory that lists the key without the key's own response signature: the
		// resolver does not hand the key out, so the request does not verify either.
		await serves(origin, document, [{ privKey: stranger.keyPair.privateKey, keyid: stranger.thumbprint }], wallMs);
		expect(await verifies(origin, { url, body, headers: out })).toBe(false);
	});

	test("sign a directory response that verifyDirectoryResponse accepts for the served authority only", async ({
		keys,
		clock,
	}) => {
		const wallMs = clock().wall();
		const { keyPair, thumbprint: keyid } = await keys("directory-signer");
		const doc = await served(
			await directoryDocument([keyPair.publicKey]),
			[{ privKey: keyPair.privateKey, keyid }],
			AUTHORITY,
			wallMs,
		);
		const body = utf8Bytes(doc.body);
		const x = (JSON.parse(doc.body) as WBAFile).keys?.[0]?.x ?? "";
		const pub = b64urlToBytes(x);
		const now = Math.floor(wallMs / 1000);
		expect(await verifyDirectoryResponse({ authority: AUTHORITY, headers: doc.headers, body }, [pub], now)).toEqual(
			new Set([keyid]),
		);
		expect(
			await verifyDirectoryResponse({ authority: "other.example", headers: doc.headers, body }, [pub], now),
		).toEqual(new Set());
	});
});

describe("identity helpers", () => {
	test("drive the client as the minted agent", async ({ peer, origin, client, agent }) => {
		peer.answer(Answer.json({ ver: ProtocolVersion }));
		const directory = agent.directoryOn(origin);
		const account = client(peer, {
			signatureAgent: directory,
			endpointResolver: endpointAt(peer.url),
		});
		await account.getAccountStatus({ exchange: peer.host });
		expect(peer.requests).toHaveLength(1);
		const [req] = peer.requests;
		if (req === undefined) throw new Error("nothing was sent");
		expect(await verifies(origin, { url: req.url, body: req.body, headers: req.fields() })).toBe(true);
	});

	test("build the directory document the WBA schema describes", async () => {
		const a = await generateKey();
		const b = await generateKey();
		const now = new Date("2026-01-01T00:00:00Z");
		const doc = await directoryDocument([a.keyPair.publicKey, b.keyPair.publicKey], { now });
		expect(parseWire(WBAFileSchema, doc).success).toBe(true);
		expect(doc.keys).toHaveLength(2);
		const first = doc.keys?.[0];
		expect(first).toMatchObject({ kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig" });
		expect(first?.not_before).toBe("2025-12-31T23:55:00.000Z");
		expect(first?.not_after).toBe(new Date(now.getTime() + DEFAULT_KEY_VALIDITY_MS).toISOString());
		expect(doc).not.toHaveProperty("revocation_url");
		const short = await directoryDocument([a.keyPair.publicKey], { now, validForMs: 60_000 });
		expect(short.keys?.[0]?.not_after).toBe("2026-01-01T00:01:00.000Z");
	});
});
