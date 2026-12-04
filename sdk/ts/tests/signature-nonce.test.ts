// The signing transport stamps a fresh RFC 9421 nonce on every signature.
//
// Ed25519 is deterministic and created/expires have one-second resolution, so
// without the nonce two identical requests in the same second sign to the same
// bytes and the replay store refuses the second one. These tests pin that the
// nonce removes that collision and that replay protection still holds.

import { describe } from "vitest";
import { appendSignature, signRequest } from "../core/sign-request.ts";
import { createSigningTransport, type SigningTransportOptions } from "../core/signing-transport.ts";
import { type VerifyRequestHeaders, verifyRequestServer } from "../core/verify-request.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { b64urlToBytes } from "./harness/keys.ts";
import { headersFor, keyidResolver, memoryReplayStore } from "./harness/requests.ts";
import { expect, type Fixtures, test } from "./harness/test.ts";

const PATH = "/fora.v1.ExchangeService/DiscoverResources";
const BODY = new Uint8Array(new TextEncoder().encode('{"ver":"1"}')) as Uint8Array<ArrayBuffer>;
const CREATED = 1_700_000_000;
const EXPIRES = 1_700_000_300;
const NONCE = /;nonce="([^"]*)"/;

type Context = Pick<Fixtures, "peer" | "ownClient" | "agent" | "clock">;

function fixture({ peer, ownClient, agent, clock }: Context) {
	const { private: privKey, pub } = agent.keys;
	const { keyId: keyid, directoryUrl: signatureAgent } = agent;
	const store = memoryReplayStore();
	const url = peer.urlFor(PATH);
	const verifyAt = clock((CREATED + 10) * 1000);
	/** The server's verdict on a request to `at` with `body` and `headers`, against
	 * the fixture's one replay store. */
	const verify = (headers: Record<string, string>, at = url, body = BODY) =>
		verifyRequestServer({
			method: "POST",
			url: at,
			body,
			headers: headers as VerifyRequestHeaders,
			resolve: keyidResolver({ [keyid]: pub }),
			replayStore: store,
			now: verifyAt.unix,
			maxSignatureAge: EXPIRES - CREATED,
		});
	// A fixed window: created/expires are identical on every signature, the
	// collision condition.
	const window = () => [CREATED, EXPIRES] as [number, number];
	return {
		privKey,
		keyid,
		verify,
		window,
		signatureAgent,
		url,
		/** A signing transport over the peer, under the fixed window. */
		transport: (extra: Partial<SigningTransportOptions> = {}) =>
			createSigningTransport(ownClient(peer).outbound, {
				privKey,
				keyid,
				signatureAgent,
				window,
				...extra,
			}),
		/** The headers of every request the peer received, in order. */
		get sent(): Record<string, string>[] {
			return peer.requests.map((r) => r.fields());
		},
	};
}

describe("signing transport nonce", () => {
	test("gives identical requests unique signatures that both pass", async ({ peer, ownClient, agent, clock }) => {
		const f = fixture({ peer, ownClient, agent, clock });
		const signing = f.transport();
		await signing(f.url, { method: "POST", body: BODY });
		await signing(f.url, { method: "POST", body: BODY });
		const [first, second] = f.sent as [Record<string, string>, Record<string, string>];

		const n1 = NONCE.exec(first["signature-input"] ?? "")?.[1];
		const n2 = NONCE.exec(second["signature-input"] ?? "")?.[1];
		expect(n1).toBeDefined();
		expect(b64urlToBytes(n1 ?? "").length).toBe(64);
		expect(n1).not.toBe(n2);
		expect(first.signature).not.toBe(second.signature);
		// Only the nonce differs: created/expires are unchanged.
		expect(first["signature-input"]?.replace(NONCE, "")).toBe(second["signature-input"]?.replace(NONCE, ""));

		expect(await f.verify(first)).toMatchObject({ valid: true });
		expect(await f.verify(second)).toMatchObject({ valid: true });
	});

	test("rejects an exact replay", async ({ peer, ownClient, agent, clock }) => {
		const f = fixture({ peer, ownClient, agent, clock });
		const signing = f.transport();
		await signing(f.url, { method: "POST", body: BODY });
		const headers = f.sent[0] as Record<string, string>;
		expect(await f.verify(headers)).toMatchObject({ valid: true });
		expect(await f.verify({ ...headers })).toMatchObject({ valid: false, reason: "replay" });
	});

	for (const [name, edit] of [
		["changed", (s: string) => s.replace(NONCE, `;nonce="${"A".repeat(86)}"`)],
		["removed", (s: string) => s.replace(NONCE, "")],
	] as const)
		test(`fails verification when the nonce is ${name}`, async ({ peer, ownClient, agent, clock }) => {
			const f = fixture({ peer, ownClient, agent, clock });
			const signing = f.transport();
			await signing(f.url, { method: "POST", body: BODY });
			const headers = { ...(f.sent[0] as Record<string, string>) };
			headers["signature-input"] = edit(headers["signature-input"] ?? "");
			expect(await f.verify(headers)).toMatchObject({ valid: false, reason: "signature" });
		});

	test("accepts a signature without a nonce, which the profile permits", async ({ peer, ownClient, agent, clock }) => {
		const f = fixture({ peer, ownClient, agent, clock });
		const signed = await signRequest(f.privKey, {
			method: "POST",
			url: f.url,
			body: BODY,
			authorization: "",
			signatureAgent: f.signatureAgent,
			keyid: f.keyid,
			created: CREATED,
			expires: EXPIRES,
		});
		expect(signed.signatureInput).not.toContain("nonce");
		expect(await f.verify(headersFor(signed))).toMatchObject({ valid: true });
	});
});

describe("signing transport nonce", () => {
	test("rejects and sends nothing when random generation fails", async ({ peer, ownClient, agent, clock }) => {
		const f = fixture({ peer, ownClient, agent, clock });
		const signing = f.transport({
			nonce: () => {
				throw new Error("entropy source unavailable");
			},
		});
		await expect(signing(f.url, { method: "POST", body: BODY })).rejects.toThrow("entropy");
		expect(f.sent).toHaveLength(0);
	});

	test("refuses a nonce source that returns an empty nonce and sends nothing", async ({
		peer,
		ownClient,
		agent,
		clock,
	}) => {
		const f = fixture({ peer, ownClient, agent, clock });
		const signing = f.transport({ nonce: () => "" });
		await expect(signing(f.url, { method: "POST", body: BODY })).rejects.toThrow("empty nonce");
		expect(f.sent).toHaveLength(0);
	});
});

describe("signing helpers nonce validation", () => {
	// A quote would end the quoted parameter early, and the SDKs would write
	// different bytes for the same input. Go and Python test the same cases.
	for (const nonce of ['abc";expires=1', "a\\b", "a b", "abc=", "a+b/c", "é"]) {
		test(`rejects ${JSON.stringify(nonce)} in signRequest and appendSignature`, async ({ agent }) => {
			const opts = {
				method: "POST",
				url: `https://exchange.fora.test${PATH}`,
				body: BODY,
				authorization: "",
				signatureAgent: agent.directoryUrl,
				keyid: agent.keyId,
				created: CREATED,
				expires: EXPIRES,
				nonce,
			};
			const privKey = agent.keys.private;
			await expect(signRequest(privKey, opts)).rejects.toThrow("base64url");
			await expect(appendSignature(privKey, { signatureInput: "", signature: "" }, opts)).rejects.toThrow("base64url");
		});
	}
});

describe("client verbs sign with a fresh nonce", () => {
	// createClient signs through signOutbound directly, not through
	// createSigningTransport, so this is the only test of that default.
	test("accepts two identical getAccountStatus calls in the same second", async ({
		peer,
		ownClient,
		agent,
		clock,
		client,
	}) => {
		const f = fixture({ peer, ownClient, agent, clock });
		peer.answer(Answer.json({ ver: ProtocolVersion, billing_ref: "acct-1", active: true }));
		const account = client(peer, {
			endpointResolver: { resolveEndpoint: async () => peer.url },
			signWindow: f.window,
		});

		await account.getAccountStatus({ exchange: peer.host });
		await account.getAccountStatus({ exchange: peer.host });

		// Verified in the order sent, against one replay store.
		const verdicts: unknown[] = [];
		for (const req of peer.requests) {
			verdicts.push(await f.verify(req.fields(), req.url, req.body));
		}
		expect(verdicts).toMatchObject([{ valid: true }, { valid: true }]);
		const [first, second] = peer.requests.map((r) => r.fields()) as [Record<string, string>, Record<string, string>];
		const in1 = first["signature-input"] ?? "";
		const in2 = second["signature-input"] ?? "";
		expect(NONCE.exec(in1)?.[1]).toBeDefined();
		expect(NONCE.exec(in1)?.[1]).not.toBe(NONCE.exec(in2)?.[1]);
		expect(first.signature).not.toBe(second.signature);
		// Only the nonce differs: created/expires are unchanged.
		expect(in1.replace(NONCE, "")).toBe(in2.replace(NONCE, ""));
	});
});
