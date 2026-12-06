// signInbound signs the HTTP method it is given (Go PoPOptions.Method): upper-cased into
// the base as @method, GET when unset, and set on the returned Request. A proof made for
// one method verifies through verifyAgentBinding for that method only.

import { describe } from "vitest";
import { signInbound } from "../core/sign.ts";
import { verifyAgentBinding } from "../src/pop.ts";
import { expect, type Keys, test } from "./harness/test.ts";

async function agentProof(keys: Keys): Promise<{ kp: CryptoKeyPair; agentId: string; url: string }> {
	const { keyPair: kp, thumbprint: agentId } = await keys("inbound");
	return { kp, agentId, url: `https://cdn.example/a%2Fb/doc?agent_id=${agentId}` };
}

describe("signInbound signs the method it is given", () => {
	test("a HEAD proof round-trips through verifyAgentBinding as HEAD", async ({ keys, agent }) => {
		const { kp, agentId, url } = await agentProof(keys);
		const req = await signInbound(kp, url, { signatureAgent: agent.directoryUrl, method: "HEAD" });
		expect(req.method).toBe("HEAD");
		const res = await verifyAgentBinding({ url, method: req.method, headers: req.headers, agentId });
		expect(res).toMatchObject({ ok: true, signatureAgent: agent.directoryUrl });
	});

	test("refuses a HEAD proof verified as GET, and a GET proof verified as HEAD", async ({ keys, agent }) => {
		const { kp, agentId, url } = await agentProof(keys);
		const head = await signInbound(kp, url, { signatureAgent: agent.directoryUrl, method: "HEAD" });
		const asGet = await verifyAgentBinding({ url, method: "GET", headers: head.headers, agentId });
		expect(asGet).toEqual({ ok: false, reason: "pop_sig_invalid" });
		const get = await signInbound(kp, url, { signatureAgent: agent.directoryUrl });
		const asHead = await verifyAgentBinding({ url, method: "HEAD", headers: get.headers, agentId });
		expect(asHead).toEqual({ ok: false, reason: "pop_sig_invalid" });
	});

	test("upper-cases the method into the base, so a lowercase method verifies as its uppercase form", async ({
		keys,
		agent,
	}) => {
		const { kp, agentId, url } = await agentProof(keys);
		const req = await signInbound(kp, url, { signatureAgent: agent.directoryUrl, method: "head" });
		expect(req.method).toBe("HEAD");
		const res = await verifyAgentBinding({ url, method: "HEAD", headers: req.headers, agentId });
		expect(res.ok).toBe(true);
	});

	test("signs GET when the method is unset or empty", async ({ keys, agent }) => {
		const { kp, agentId, url } = await agentProof(keys);
		for (const opts of [{}, { method: "" }]) {
			const req = await signInbound(kp, url, { signatureAgent: agent.directoryUrl, ...opts });
			expect(req.method).toBe("GET");
			expect((await verifyAgentBinding({ url, method: "GET", headers: req.headers, agentId })).ok).toBe(true);
		}
	});

	test("refuses a method carrying a control byte before signing", async ({ keys, agent }) => {
		const { kp, url } = await agentProof(keys);
		await expect(signInbound(kp, url, { signatureAgent: agent.directoryUrl, method: "GE\nT" })).rejects.toThrow(
			"method carries a control byte at byte 2",
		);
	});
});
