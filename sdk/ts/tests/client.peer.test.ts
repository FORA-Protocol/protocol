// The client's delivery fetch against a live edge (harness/peernet.ts): the edge reads the
// proof the client presented. The client reaches the edge through its own guarded
// delivery dispatcher, trusting the run's test CA through `ca`. The verbs are in
// client.test.ts.

import { describe, expect, it } from "vitest";

import { verifyAgentBinding } from "../src/pop.ts";
import { thumbprint } from "../src/thumbprint.ts";
import { agentClient, REQUESTER } from "./harness/client.ts";
import { startPeer } from "./harness/peernet.ts";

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
		const edge = await startPeer(() => ({ status: 200, body: "body", headers: { "content-type": "text/plain" } }));

		const { client, agent } = await agentClient({ ca: edge.ca, requester: REQUESTER });
		const raw = agent.pub;
		await client.fetch(`${edge.url}/x`);

		expect(edge.requests(), "the fetch reached the edge once").toHaveLength(1);
		const [request] = edge.requests();
		const proof = request?.headers ?? new Headers();
		expect(proof.get("x-fora-agent-key"), "no proof header reached the edge").not.toBeNull();
		expect(proof.get("x-fora-agent-key")).toBe(base64url(raw));

		// The proof is a Web Bot Auth signature: it names the agent's directory, carries a
		// 64-byte nonce, and verifies for the agent the URL is bound to.
		expect(proof.get("signature-agent")).toBe('sig1="https://agent.test"');
		expect(/;nonce="([^"]*)"/.exec(proof.get("signature-input") ?? "")?.[1]).toHaveLength(86);
		const verdict = await verifyAgentBinding({
			url: request?.url ?? "",
			method: "GET",
			headers: proof,
			agentId: await thumbprint(raw),
		});
		expect(verdict).toEqual({ ok: true, signatureAgent: "https://agent.test" });
	});
});
