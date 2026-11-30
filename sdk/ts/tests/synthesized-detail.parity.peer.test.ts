// The content leg's synthesized detail, replayed against the Go oracle with a live edge
// (tests/peernet.ts). The edge answers a refusal token; the client promotes it into a
// typed reason it writes the envelope around. Why these details are pinned at all, and
// the registration pre-check's rows, are in synthesized-detail.parity.test.ts.

import { describe, expect, it } from "vitest";

import { createClient, ForaCallError } from "../client/index.ts";
import { agentKeys, JSON_TYPE, startPeer } from "./peernet.ts";
import { edgeVectors, expectsRecordedDetail } from "./synthesized-detail-vectors.ts";

/** Fetches from a live edge that refuses with `token`, through the client's own guarded
 * delivery dispatcher, trusting the run's test CA. */
async function refusedByTheEdge(token: string): Promise<ForaCallError> {
	const edge = await startPeer(() => ({
		status: 403,
		body: JSON.stringify({ error: "denied", reason: token }),
		headers: JSON_TYPE,
	}));
	const keys = await agentKeys();
	const client = createClient("https://exchange.test", {
		signer: { privKey: keys.privateKey, keyid: "agent.v1" },
		signatureAgent: "https://agent.test",
		agentPublicKey: keys.publicKey,
		ca: edge.ca,
	});
	return (await client.fetch(`${edge.url}/doc`).catch((e: unknown) => e)) as ForaCallError;
}

describe("the content leg's synthesized detail", () => {
	for (const v of edgeVectors) {
		it(v.name, async () => {
			const err = await refusedByTheEdge(v.reason_token);

			expect(err).toBeInstanceOf(ForaCallError);
			// The raw token reaches the caller either way; only the typed reason is at
			// stake, so a row that records none must still carry the refusal.
			expect(err.reasonOf()).toBe(v.reason_token);

			if (v.reason_field === "") {
				// The protocol records no reason for this token, or records two and so
				// cannot say which check ran. Promoting one would attribute a failure the
				// wire never attributed.
				expect(err.detail).toBeUndefined();
				return;
			}
			expectsRecordedDetail(err, v);
		});
	}
});
