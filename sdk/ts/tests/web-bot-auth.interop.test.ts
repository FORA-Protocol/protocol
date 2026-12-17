// Interop with Cloudflare's web-bot-auth library, an independent implementation of the
// Web Bot Auth profile (draft-ietf-webbotauth-httpsig-protocol-00). The SDK's own
// vectors prove the three SDKs agree with each other; this proves they agree with a
// library none of them shares code with, in both directions:
//
//   (a) web-bot-auth's verify accepts a request signature and a delivery proof the TS
//       SDK signs;
//   (b) web-bot-auth's verify accepts the Go-emitted documented examples and the
//       delivery-proof vectors;
//   (c) the TS verifier accepts a signature web-bot-auth's sign makes once it is asked
//       to cover the components a FORA RPC requires.
//
// web-bot-auth requires the resolved verifier's keyid to equal the signature's keyid,
// and computes it as the RFC 7638 thumbprint, so every signature here names its key by
// thumbprint. It also requires a nonce to be 64 bytes in canonical encoding, so the SDK
// signatures carry the nonce the signing transport and the delivery client mint.

import { describe } from "vitest";
import { sign, verify } from "web-bot-auth";
import { signerFromJWK, verifierFromJWK } from "web-bot-auth/crypto";
import popVectors from "../../go/helpers/testdata/pop-vectors.json";
import signRequestVectors from "../../go/helpers/testdata/sign-request-vectors.json";
import { signInbound } from "../core/sign.ts";
import { contentDigest, signRequest } from "../core/sign-request.ts";
import { newNonce } from "../core/signing-transport.ts";
import { verifyRequestServer } from "../core/verify-request.ts";
import { encodeBase64Url, utf8Bytes } from "../src/base64url.ts";
import { EXCHANGE_URL } from "./harness/client.ts";
import { namedCases } from "./harness/corpus.ts";
import { b64urlToBytes, hexToBytes } from "./harness/keys.ts";
import { ed25519Jwk } from "./harness/origin.ts";
import { directoryResolver, headersFor, memoryReplayStore } from "./harness/requests.ts";
import { expect, type Keys, test } from "./harness/test.ts";

const URL_ = `${EXCHANGE_URL}/fora.v1.ExchangeService/DiscoverResources`;
const CREATED = 1_790_812_801;
const BODY = utf8Bytes('{"q":1}');

/** A named key, its private JWK for web-bot-auth's signer, and its thumbprint keyid. */
async function agentKey(keys: Keys): Promise<{ keyPair: CryptoKeyPair; jwk: JsonWebKey; keyid: string }> {
	const { keyPair, pub, seed, thumbprint: keyid } = await keys("web-bot-auth-signer");
	const jwk = { ...ed25519Jwk(encodeBase64Url(pub)), d: encodeBase64Url(seed) };
	return { keyPair, jwk, keyid };
}

/** web-bot-auth's verify over `request`, resolving only `keyid` to the key `x` names. */
async function wbaVerify(request: Request, x: string, keyid: string, nowSec: number) {
	const verifier = await verifierFromJWK(ed25519Jwk(x));
	expect(verifier.keyid).toBe(keyid);
	return verify(request, {
		resolver: (candidate) => {
			if (candidate.keyid !== keyid) throw new Error(`unknown key ${candidate.keyid}`);
			return verifier;
		},
		now: new Date(nowSec * 1000),
		maxAge: 300,
	});
}

describe("web-bot-auth verifies what the TS SDK signs", () => {
	test("accepts a FORA RPC request signature", async ({ keys, agent }) => {
		const { keyPair, jwk, keyid } = await agentKey(keys);
		const signed = await signRequest(keyPair.privateKey, {
			method: "POST",
			url: URL_,
			body: BODY,
			authorization: "",
			signatureAgent: agent.directoryUrl,
			keyid,
			created: CREATED,
			expires: CREATED + 300,
			nonce: newNonce(),
		});
		const request = new Request(URL_, {
			method: "POST",
			body: BODY,
			headers: headersFor(signed),
		});
		const verified = await wbaVerify(request, jwk.x ?? "", keyid, CREATED + 10);
		expect(verified.keyid).toBe(keyid);
		expect(verified.tag).toBe("web-bot-auth");
	});

	test("accepts a delivery proof", async ({ keys, agent }) => {
		const { keyPair, jwk, keyid } = await agentKey(keys);
		const url = `https://cdn.example/doc?agent_id=${keyid}`;
		const proof = await signInbound(keyPair, url, {
			signatureAgent: agent.directoryUrl,
			nonce: newNonce(),
			window: () => [CREATED, CREATED + 300],
		});
		const verified = await wbaVerify(proof, jwk.x ?? "", keyid, CREATED + 10);
		expect(verified.keyid).toBe(keyid);
	});
});

describe("web-bot-auth verifies the Go-emitted vectors", () => {
	const docExamples = ["doc_single_hop_example", "doc_broker_example"] as const;
	for (const { row: v } of namedCases("sign-request", signRequestVectors.vectors, docExamples)) {
		test(`accepts the sign-request vector ${v.name}`, async () => {
			const headers = new Headers();
			for (const [k, values] of Object.entries(v.emitted_headers)) for (const x of values) headers.append(k, x);
			const request = new Request(v.url, { method: v.method, headers, body: hexToBytes(v.body_hex) });
			await wbaVerify(request, v.pubkey_b64url, v.keyid, Math.floor((v.created + v.expires) / 2));
		});
	}

	for (const { pointer, row: v } of namedCases("pop", popVectors, ["valid", "valid_no_nonce"])) {
		test(`accepts the delivery-proof vector ${pointer}`, async () => {
			const request = new Request(v.url, {
				method: "GET",
				headers: { "signature-agent": v.signature_agent, "signature-input": v.signature_input, signature: v.signature },
			});
			await wbaVerify(request, v.presented_key_b64url, v.agent_id, v.now_unix);
		});
	}
});

describe("the TS verifier accepts what web-bot-auth signs", () => {
	test("accepts a web-bot-auth signature covering the FORA RPC components", async ({ keys, clock, agent }) => {
		const { jwk, keyid } = await agentKey(keys);
		const digest = await contentDigest(BODY);
		const request = new Request(URL_, {
			method: "POST",
			body: BODY,
			headers: { "signature-agent": `sig1="${agent.directoryUrl}"`, "content-digest": digest, authorization: "" },
		});
		const fields = await sign(request, {
			signer: await signerFromJWK(jwk),
			created: new Date(CREATED * 1000),
			expires: new Date((CREATED + 240) * 1000),
			target: "@target-uri",
			additionalComponents: ["@method", "content-digest", "authorization"],
		});
		const verdict = await verifyRequestServer({
			method: "POST",
			url: URL_,
			body: BODY,
			headers: headersFor({
				contentDigest: digest,
				authorization: "",
				signatureAgent: `sig1="${agent.directoryUrl}"`,
				...fields,
			}),
			resolve: directoryResolver([{ directory: agent.directoryUrl, keyid, pub: b64urlToBytes(jwk.x ?? "") }]),
			replayStore: memoryReplayStore(),
			now: clock((CREATED + 10) * 1000).unix,
		});
		expect(verdict).toEqual({
			valid: true,
			keyid,
			signatureAgent: agent.directoryUrl,
			keyDirectory: `${agent.directoryUrl}/.well-known/http-message-signatures-directory`,
		});
	});
});
