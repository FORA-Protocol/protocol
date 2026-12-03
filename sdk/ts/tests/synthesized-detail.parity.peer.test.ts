// The content leg's synthesized detail, replayed against the Go oracle with a live edge
// (harness/peernet.ts). The edge answers a refusal token; the client promotes it into a
// typed reason it writes the envelope around. Why these details are pinned at all, and
// the registration pre-check's rows, are in synthesized-detail.parity.test.ts.

import { describe, expect, it } from "vitest";

import { ForaCallError } from "../client/index.ts";
import { agentClient } from "./harness/client.ts";
import { edgeVectors, expectsRecordedDetail } from "./harness/corpus.ts";
import { JSON_TYPE } from "./harness/loopback.ts";
import { startPeer } from "./harness/peernet.ts";

/** Fetches from a live edge that refuses with `token`, through the client's own guarded
 * delivery dispatcher, trusting the run's test CA. */
async function refusedByTheEdge(token: string): Promise<ForaCallError> {
	const edge = await startPeer(() => ({
		status: 403,
		body: JSON.stringify({ error: "denied", reason: token }),
		headers: JSON_TYPE,
	}));
	const { client } = await agentClient({ ca: edge.ca });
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
