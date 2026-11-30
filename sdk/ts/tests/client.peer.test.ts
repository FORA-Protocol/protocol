// The client's delivery fetch against a live edge (tests/peernet.ts): the edge reads the
// proof the client presented. The client reaches the edge through its own guarded
// delivery dispatcher, trusting the run's test CA through `ca`. The verbs are in
// client.test.ts.

import { describe, expect, it } from "vitest";

import { createClient } from "../client/index.ts";
import { verifyAgentBinding } from "../src/pop.ts";
import { thumbprint } from "../src/thumbprint.ts";
import { agentKeys, servePeer } from "./peernet.ts";

/** Unpadded base64url, the encoding the agent-key header carries. */
function base64url(bytes: Uint8Array): string {
	return Buffer.from(bytes).toString("base64url");
}

describe("fetch", () => {
	// The protocol carries ONE agent identity: agent_identity_hash is the thumbprint of
	// the request-signing key and the delivery URL is bound to it, so a proof minted under
	// any other key presents an identity the URL was not issued to and the edge refuses
	// it. This drives a real fetch and reads the key the client actually presented.
	it("proves possession of the SIGNER's key, not a second one", async () => {
		const keys = await agentKeys();
		const raw = new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey));

		let presented: string | undefined;
		let proof: Headers | undefined;
		let target = "";
		const edge = await servePeer((req, res) => {
			presented = req.headers["x-fora-agent-key"] as string | undefined;
			proof = new Headers(req.headers as Record<string, string>);
			target = `https://${req.headers.host}${req.url}`;
			res.writeHead(200, { "content-type": "text/plain" });
			res.end("body");
		});

		const client = createClient("https://exchange.test", {
			requester: { id: "agent-1", domain: "agent.test", type: "REQUESTER_TYPE_AGENT" },
			signer: { privKey: keys.privateKey, keyid: "agent.v1" },
			signatureAgent: "https://agent.test",
			agentPublicKey: keys.publicKey,
			ca: edge.ca,
		});
		await client.fetch(`${edge.url}/x`);

		expect(presented, "no proof header reached the edge").toBeDefined();
		expect(presented).toBe(base64url(raw));

		// The proof is a Web Bot Auth signature: it names the agent's directory, carries a
		// 64-byte nonce, and verifies for the agent the URL is bound to.
		expect(proof?.get("signature-agent")).toBe('sig1="https://agent.test"');
		expect(/;nonce="([^"]*)"/.exec(proof?.get("signature-input") ?? "")?.[1]).toHaveLength(86);
		const verdict = await verifyAgentBinding({
			url: target,
			method: "GET",
			headers: proof ?? new Headers(),
			agentId: await thumbprint(raw),
		});
		expect(verdict).toEqual({ ok: true, signatureAgent: "https://agent.test" });
	});
});
