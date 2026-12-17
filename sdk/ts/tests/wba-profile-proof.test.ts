// The delivery-proof half of the Web Bot Auth profile: which covered sets verifyAgentBinding
// accepts and which refusals it answers with Accept-Signature. Split from wba-profile.test.ts.

import { describe } from "vitest";
import { buildSignatureBase, requestComponentValue, signatureInputInner } from "../core/sign-request.ts";
import { type CoveredComponent, keyed, plain } from "../core/wba.ts";
import { encodeBase64Url, stdBase64, utf8Bytes } from "../src/base64url.ts";
import { AGENT_KEY_HEADER, POP_ACCEPT_SIGNATURE, verifyAgentBinding } from "../src/pop.ts";
import { AGENT_DIRECTORY } from "./harness/agent.ts";
import type { NewClock } from "./harness/clocks.ts";
import type { KeyPair } from "./harness/keys.ts";
import { expect, type Keys, test } from "./harness/test.ts";

const CREATED = 1_700_000_000;

// A signature the test signs over exactly the components it chooses, through the SDK's
// own base builder, so the only refusal left is the profile rule under test.
async function rawProof(
	id: KeyPair,
	url: string,
	covered: CoveredComponent[],
	headers: Record<string, string>,
	label = "sig1",
): Promise<{ input: string; signature: string }> {
	const inner = signatureInputInner({
		covered,
		keyid: id.thumbprint,
		alg: "ed25519",
		created: CREATED,
		expires: CREATED + 300,
		tag: "web-bot-auth",
	});
	// A covered set the base builder cannot resolve, such as a parameter on @method, is
	// signed over a placeholder: the verifier must refuse it before the signature check.
	let base: string;
	try {
		base = buildSignatureBase(covered, requestComponentValue({ method: "GET", url, header: (n) => headers[n] }), inner);
	} catch {
		base = "unresolvable";
	}
	const sig = await id.sign(utf8Bytes(base));
	return { input: `${label}=${inner}`, signature: `${label}=:${stdBase64(sig)}:` };
}

// proofFor signs a delivery proof over `covered` with a fresh key, then hands the
// request headers to `alter` (which may change or drop any of them) and verifies.
async function proofFor(
	keys: Keys,
	clock: NewClock,
	covered: CoveredComponent[],
	alter: (h: Headers) => void = () => {},
): Promise<Awaited<ReturnType<typeof verifyAgentBinding>>> {
	const id = await keys("proof");
	const agentId = id.thumbprint;
	const url = `https://cdn.example/doc?agent_id=${agentId}`;
	const signed: Record<string, string> = {
		"signature-agent": `sig1="${AGENT_DIRECTORY}"`,
		"x-extra": "1",
		[AGENT_KEY_HEADER]: encodeBase64Url(id.pub),
	};
	const proof = await rawProof(id, url, covered, signed);
	const headers = new Headers({ ...signed, "signature-input": proof.input, signature: proof.signature });
	alter(headers);
	return verifyAgentBinding({ url, method: "GET", headers, agentId, now: clock((CREATED + 10) * 1000).now });
}

const member = keyed("signature-agent", "sig1");
const WITH_EXTRA = [plain("@method"), plain("@target-uri"), member, plain("x-extra")];
function acceptsSupersets(): void {
	const supersets: Array<[string, CoveredComponent[]]> = [
		["the profile's set and one more header", [plain("@method"), plain("@target-uri"), member, plain("x-extra")]],
		["@authority first, then the profile's set", [plain("@authority"), plain("@method"), plain("@target-uri"), member]],
		[
			"the profile's set in another order with the presented-key header",
			[member, plain(AGENT_KEY_HEADER), plain("@target-uri"), plain("@method")],
		],
	];
	for (const [name, covered] of supersets) {
		test(`accepts ${name}`, async ({ keys, clock }) => {
			expect(await proofFor(keys, clock, covered)).toMatchObject({ ok: true, signatureAgent: AGENT_DIRECTORY });
		});
	}
}

function refusesMissing(): void {
	const missing: Array<[string, CoveredComponent[]]> = [
		["no @target-uri", [plain("@method"), member, plain("x-extra")]],
		["no @method", [plain("@authority"), plain("@target-uri"), member]],
		["no Signature-Agent member", [plain("@method"), plain("@target-uri"), plain("x-extra")]],
		[
			"@method only with a parameter",
			[{ name: "@method", params: [{ key: "req", value: true }] }, plain("@target-uri"), member],
		],
	];
	for (const [name, covered] of missing) {
		test(`refuses ${name} as bad_covered_components and answers with Accept-Signature`, async ({ keys, clock }) => {
			expect(await proofFor(keys, clock, covered)).toEqual({
				ok: false,
				reason: "bad_covered_components",
				acceptSignature: POP_ACCEPT_SIGNATURE,
			});
		});
	}
}

function refusesSingly(): void {
	test("refuses a covered header the request no longer carries as bad_covered_components, with Accept-Signature", async ({
		keys,
		clock,
	}) => {
		const covered = WITH_EXTRA;
		expect(await proofFor(keys, clock, covered, (h) => h.delete("x-extra"))).toEqual({
			ok: false,
			reason: "bad_covered_components",
			acceptSignature: POP_ACCEPT_SIGNATURE,
		});
	});

	test("refuses a proof covering x-missing-header, which the request never carried, as bad_covered_components with Accept-Signature", async ({
		keys,
		clock,
	}) => {
		const covered = [plain("@method"), plain("@target-uri"), member, plain("x-missing-header")];
		expect(await proofFor(keys, clock, covered)).toEqual({
			ok: false,
			reason: "bad_covered_components",
			acceptSignature: POP_ACCEPT_SIGNATURE,
		});
	});

	test("refuses a covered Signature-Agent the request no longer carries as bad_covered_components", async ({
		keys,
		clock,
	}) => {
		const result = await proofFor(keys, clock, [plain("@method"), plain("@target-uri"), member], (h) =>
			h.delete("signature-agent"),
		);
		expect(result).toEqual({ ok: false, reason: "bad_covered_components", acceptSignature: POP_ACCEPT_SIGNATURE });
	});

	test("refuses a superset whose extra header changed after signing as pop_sig_invalid, with no Accept-Signature", async ({
		keys,
		clock,
	}) => {
		const covered = WITH_EXTRA;
		expect(await proofFor(keys, clock, covered, (h) => h.set("x-extra", "2"))).toEqual({
			ok: false,
			reason: "pop_sig_invalid",
		});
	});
}

function refusesMalformed(): void {
	test("answers an unsigned fetch, or one missing either signature header, with missing_sig and Accept-Signature", async ({
		keys,
		clock,
	}) => {
		const covered = [plain("@method"), plain("@target-uri"), member];
		const want = { ok: false, reason: "missing_sig", acceptSignature: POP_ACCEPT_SIGNATURE };
		expect(await proofFor(keys, clock, covered, (h) => h.delete("signature-input"))).toEqual(want);
		expect(await proofFor(keys, clock, covered, (h) => h.delete("signature"))).toEqual(want);
	});

	test("refuses a Signature-Input that does not parse as malformed_sig_input, with no Accept-Signature", async ({
		keys,
		clock,
	}) => {
		const result = await proofFor(keys, clock, [plain("@method"), plain("@target-uri"), member], (h) =>
			h.set("signature-input", "sig1=("),
		);
		expect(result).toEqual({ ok: false, reason: "malformed_sig_input" });
	});

	test("refuses a member that is not an https origin as bad_signature_agent and answers with Accept-Signature", async ({
		keys,
		clock,
	}) => {
		const covered = [plain("@method"), plain("@target-uri"), member];
		const result = await proofFor(keys, clock, covered, (h) => h.set("signature-agent", 'sig1="http://agent.example"'));
		// The answer is the one token for every member rule; the rule stays beside it, for the log.
		expect(result).toEqual({
			ok: false,
			reason: "bad_signature_agent",
			refusal: "signature_agent_not_origin",
			acceptSignature: POP_ACCEPT_SIGNATURE,
		});
	});
}

describe("verifyAgentBinding accepts a covered set that includes the profile's", () => {
	acceptsSupersets();
	refusesMissing();
	refusesSingly();
	refusesMalformed();
});
