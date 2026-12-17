// The Web Bot Auth profile pieces the signers and verifiers share, ported from
// sdk/go/helpers/wba_profile_test.go: what counts as an https origin, what no profile
// signature may carry, the Accept-Signature value, and which refusals a verifier
// answers with it.

import { describe } from "vitest";
import {
	acceptSignature,
	buildSignatureBase,
	checkHttpsOrigin,
	contentDigest,
	MAX_SIGNATURE_LIFETIME,
	requestComponentValue,
	signatureInputInner,
	signRequest,
	WebBotAuthError,
} from "../core/sign-request.ts";
import { verifyMultisigRequestServer } from "../core/verify-multisig-request.ts";
import { type VerifyVerdict, verifyRequestServer } from "../core/verify-request.ts";
import { type CoveredComponent, keyed, plain } from "../core/wba.ts";
import { stdBase64, utf8Bytes } from "../src/base64url.ts";
import { AGENT_DIRECTORY, AGENT_KEY_ID } from "./harness/agent.ts";
import { EXCHANGE_URL, thrown } from "./harness/client.ts";
import type { NewClock } from "./harness/clocks.ts";
import { b64urlToBytes } from "./harness/keys.ts";
import { directoryResolver, memoryReplayStore } from "./harness/requests.ts";
import { expect, type Keys, test } from "./harness/test.ts";

const SEED = "55565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f7071727374";
// The public half of SEED, as the sign-request vectors record it.
const PUB = "rGv1a5oEriM-jaKs3KzrFzzn4Hb180dA4XuZ0bAs_gk";
const URL_ = `${EXCHANGE_URL}/fora.v1.ExchangeService/DiscoverResources`;
const CREATED = 1_700_000_000;
const BODY = utf8Bytes("x");
const FORA_RPC = ["@method", "@target-uri", "content-digest", "authorization"].map(plain);

describe("checkHttpsOrigin", () => {
	for (const ok of [
		"https://agent.example",
		"https://agent.example:8443",
		"https://127.0.0.1",
		"https://[::1]:8443",
		"https://xn--bcher-kva.example",
		"https://a_b.example",
	]) {
		test(`accepts ${ok}`, () => {
			expect(() => checkHttpsOrigin(ok)).not.toThrow();
		});
	}
	for (const bad of [
		"",
		"agent.example",
		"http://agent.example",
		"HTTPS://agent.example",
		"https://Agent.example",
		"https://agent.example/",
		"https://agent.example/keys",
		"https://agent.example?x=1",
		"https://agent.example#f",
		"https://user@agent.example",
		"https://agent.example:443",
		"https://agent.example:0",
		"https://agent.example:99999",
		"https://agent.example:",
		"https://bücher.example",
		"https://",
		"https://a..example",
		"https://agent.example.",
		"https://agent.example%2F",
		'https://agent.example"',
		"https://[::1",
		"https://agent.example:08443",
	]) {
		test(`refuses ${JSON.stringify(bad)}`, () => {
			const err = thrown(() => checkHttpsOrigin(bad), WebBotAuthError);
			expect(err).toBeRefused("signature_agent_not_origin");
		});
	}
});

describe("signRequest refuses what no profile signature carries", () => {
	const ok = {
		method: "POST",
		url: URL_,
		body: BODY,
		authorization: "",
		signatureAgent: AGENT_DIRECTORY,
		keyid: AGENT_KEY_ID,
		created: CREATED,
		expires: CREATED + MAX_SIGNATURE_LIFETIME,
	};
	const cases: Array<[string, Partial<typeof ok> & { label?: string; nonce?: string }, string]> = [
		["no Signature-Agent", { signatureAgent: "" }, "signature_agent_required"],
		["plaintext origin", { signatureAgent: "http://agent.example" }, "signature_agent_not_origin"],
		["bare host", { signatureAgent: "agent.example" }, "signature_agent_not_origin"],
		["origin with another path", { signatureAgent: "https://agent.example/keys" }, "signature_agent_not_key_directory"],
		["host that ends in a dot", { signatureAgent: "https://agent.example." }, "signature_agent_not_origin"],
		["six-minute window", { expires: CREATED + 360 }, "signature_lifetime"],
		["empty window", { expires: CREATED }, "signature_lifetime"],
		["no created", { created: 0 }, "signature_lifetime"],
		["label not a key", { label: "Sig1" }, "signature_label"],
		["nonce outside base64url", { nonce: 'a"b' }, "invalid_nonce"],
	];
	for (const [name, edit, reason] of cases) {
		test(name, async ({ keys }) => {
			await expect(signRequest((await keys.fromSeed(SEED)).private, { ...ok, ...edit })).rejects.toBeRefused(reason);
		});
	}

	test("signs a window of exactly MAX_SIGNATURE_LIFETIME under an explicit label", async ({ keys }) => {
		const signed = await signRequest((await keys.fromSeed(SEED)).private, { ...ok, label: "agent" });
		expect(signed.signatureAgent).toBe(`agent="${AGENT_DIRECTORY}/.well-known/http-message-signatures-directory"`);
		expect(
			signed.signatureInput.startsWith(
				'agent=("@method" "@target-uri" "content-digest" "authorization" "signature-agent";key="agent")',
			),
		).toBe(true);
	});
});

describe("acceptSignature", () => {
	test("is the value the authentication page shows", () => {
		expect(acceptSignature()).toBe(
			'sig1=("@method" "@target-uri" "content-digest" "authorization" "signature-agent";key="sig1");created;expires;tag="web-bot-auth"',
		);
	});
});

// rawSigned signs a request whose covered set, label, tag and Signature-Agent the test
// chooses — the forms other Web Bot Auth signers send, or a refused one. The base is
// built by the same builder the SDK verifies with, so a refusal is the profile's, not a
// signature mismatch.
async function rawSigned(
	keys: Keys,
	clock: NewClock,
	opts: {
		agentHeader: string;
		covered?: CoveredComponent[];
		label?: string;
		tag?: string;
	},
): Promise<VerifyVerdict> {
	const label = opts.label ?? "sig1";
	const covered = opts.covered ?? [...FORA_RPC, keyed("signature-agent", "sig1")];
	const headers: Record<string, string> = {
		"content-digest": await contentDigest(BODY),
		authorization: "",
		"signature-agent": opts.agentHeader,
	};
	const inner = signatureInputInner({
		covered,
		keyid: AGENT_KEY_ID,
		alg: "ed25519",
		created: CREATED,
		expires: CREATED + 300,
		tag: opts.tag ?? "web-bot-auth",
	});
	let base: string;
	try {
		base = buildSignatureBase(
			covered,
			requestComponentValue({ method: "POST", url: URL_, header: (n) => headers[n] }),
			inner,
		);
	} catch {
		base = "unresolvable";
	}
	const raw = await (await keys.fromSeed(SEED)).sign(utf8Bytes(base));
	headers["signature-input"] = `${label}=${inner}`;
	headers.signature = `${label}=:${stdBase64(raw)}:`;
	return verifyRequestServer({
		method: "POST",
		url: URL_,
		body: BODY,
		headers,
		resolve: directoryResolver([{ directory: AGENT_DIRECTORY, keyid: AGENT_KEY_ID, pub: b64urlToBytes(PUB) }]),
		replayStore: memoryReplayStore(),
		now: clock(CREATED * 1000 + 100_000).unix,
	});
}

const KEY_DIRECTORY = `${AGENT_DIRECTORY}/.well-known/http-message-signatures-directory`;
const MEMBER = `sig1="${KEY_DIRECTORY}"`;
const ACCEPTED_FORMS: Array<[string, Parameters<typeof rawSigned>[2]]> = [
	["the SDK's own form, the well-known URL", { agentHeader: MEMBER }],
	["a bare origin, completed to the well-known URL", { agentHeader: `sig1="${AGENT_DIRECTORY}"` }],
	[
		"legacy String form on a single signature",
		{ agentHeader: `"${KEY_DIRECTORY}"`, covered: [...FORA_RPC, plain("signature-agent")] },
	],
	[
		"member key different from the label",
		{ agentHeader: `agent="${KEY_DIRECTORY}"`, covered: [...FORA_RPC, keyed("signature-agent", "agent")] },
	],
	[
		"other members beside the signer's, one that is ignored included",
		{ agentHeader: `x="https://x.example";type=directory, ${MEMBER}` },
	],
];

// Each refusal is answered as reason "signature"; the finer refusal names the rule, for
// the server's own log.
const ACCEPT = acceptSignature();
const REFUSED_FORMS: Array<[string, Parameters<typeof rawSigned>[2], string | undefined, VerifyVerdict["refusal"]]> = [
	["another tag", { agentHeader: MEMBER, tag: "fora" }, ACCEPT, undefined],
	[
		"the dictionary covered as plain signature-agent",
		{ agentHeader: MEMBER, covered: [...FORA_RPC, plain("signature-agent")] },
		ACCEPT,
		"signature_agent_form",
	],
	["a member that is a token", { agentHeader: "sig1=agent" }, ACCEPT, "signature_agent_form"],
	[
		"two members covered, neither keyed to the label",
		{
			agentHeader: `a="${KEY_DIRECTORY}", b="${KEY_DIRECTORY}"`,
			covered: [...FORA_RPC, keyed("signature-agent", "a"), keyed("signature-agent", "b")],
		},
		ACCEPT,
		"signature_agent_form",
	],
	[
		"a covered component with a parameter other than key",
		{
			agentHeader: MEMBER,
			covered: [...FORA_RPC, { name: "signature-agent", params: [{ key: "bs", value: true }] }],
		},
		ACCEPT,
		"signature_agent_form",
	],
	["a member that carries a parameter", { agentHeader: `${MEMBER};type=directory` }, ACCEPT, "signature_agent_ignored"],
	["no Signature-Agent covered", { agentHeader: MEMBER, covered: FORA_RPC }, ACCEPT, "missing_component"],
	[
		"authorization not covered",
		{ agentHeader: MEMBER, covered: [...FORA_RPC.slice(0, 3), keyed("signature-agent", "sig1")] },
		ACCEPT,
		"missing_component",
	],
	["a plaintext origin", { agentHeader: 'sig1="http://agent.example"' }, ACCEPT, "signature_agent_not_origin"],
	["a host that ends in a dot", { agentHeader: 'sig1="https://agent.example."' }, ACCEPT, "signature_agent_not_origin"],
	[
		"an origin with another path",
		{ agentHeader: 'sig1="https://agent.example/keys"' },
		ACCEPT,
		"signature_agent_not_key_directory",
	],
];

describe("the verifier accepts what WG-01 permits and refuses what the profile does not", () => {
	for (const [name, opts] of ACCEPTED_FORMS) {
		test(`accepts ${name}`, async ({ keys, clock }) => {
			expect(await rawSigned(keys, clock, opts)).toEqual({
				valid: true,
				keyid: AGENT_KEY_ID,
				signatureAgent: AGENT_DIRECTORY,
				keyDirectory: KEY_DIRECTORY,
			});
		});
	}

	for (const [name, opts, want, refusal] of REFUSED_FORMS) {
		test(`refuses ${name}${want ? " and answers with Accept-Signature" : ", with no Accept-Signature"}`, async ({
			keys,
			clock,
		}) => {
			const verdict = await rawSigned(keys, clock, opts);
			expect(verdict.valid).toBe(false);
			expect(verdict).toBeRefused("signature");
			expect(verdict.acceptSignature).toBe(want);
			expect(verdict.refusal).toBe(refusal);
		});
	}
});

describe("the legacy String form is accepted on one signature only", () => {
	test("refuses two signatures covering the legacy form as plain signature-agent, and asks for the dictionary", async ({
		keys,
		clock,
	}) => {
		const covered = [...FORA_RPC, plain("signature-agent")];
		const legacy = `"${AGENT_DIRECTORY}"`;
		const digest = await contentDigest(BODY);
		const fields: Record<string, string> = { "content-digest": digest, authorization: "", "signature-agent": legacy };
		const key = await keys.fromSeed(SEED);
		const sign = async (label: string) => {
			const inner = signatureInputInner({
				covered,
				keyid: AGENT_KEY_ID,
				alg: "ed25519",
				created: CREATED,
				expires: CREATED + 300,
				tag: "web-bot-auth",
			});
			const base = buildSignatureBase(
				covered,
				requestComponentValue({ method: "POST", url: URL_, header: (n) => fields[n] }),
				inner,
			);
			const sig = await key.sign(utf8Bytes(base));
			return { input: `${label}=${inner}`, signature: `${label}=:${stdBase64(sig)}:` };
		};
		const [a, b] = [await sign("sig1"), await sign("sig2")];
		// Both keys are published where the legacy value points, so only the form rule can
		// refuse the request.
		const verdict = await verifyMultisigRequestServer({
			method: "POST",
			url: URL_,
			body: BODY,
			headers: { ...fields, "signature-input": `${a.input}, ${b.input}`, signature: `${a.signature}, ${b.signature}` },
			resolve: directoryResolver([{ directory: AGENT_DIRECTORY, keyid: AGENT_KEY_ID, pub: b64urlToBytes(PUB) }]),
			replayStore: memoryReplayStore(),
			now: clock(CREATED * 1000 + 100_000).unix,
		});
		expect(verdict).toEqual({ valid: false, reason: "signature", acceptSignature: acceptSignature() });
	});
});
