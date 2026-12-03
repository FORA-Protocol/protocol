// Replay of the refusal-header corpus's delivery rows (refusal-header-vectors.json) against
// a live edge (harness/peernet.ts). The delivery fetch dials through the SSRF guard, so each
// row's answer is served by a peer the fetch reaches through its own guarded dispatcher,
// trusting the run's test CA. The RPC rows, and what the corpus pins, are in
// refusal-header.parity.test.ts.

import { describe, expect, it } from "vitest";

import { callError, deliveryAt } from "./harness/client.ts";
import { expectRecordedFields, refusalHeaderAnswer, refusalHeaderRows } from "./harness/corpus.ts";
import { startPeer } from "./harness/peernet.ts";

describe("refusal-header corpus, delivery rows", () => {
	for (const row of refusalHeaderRows.filter((r) => r.leg === "content")) {
		it(row.name, async () => {
			const edge = await startPeer(() => refusalHeaderAnswer(row));
			const err = await callError(deliveryAt(`${edge.url}/doc`, {}, { ca: edge.ca }));
			expect(edge.paths(), "the fetch never reached the edge").toEqual(["/doc"]);
			expectRecordedFields(err, row);
		});
	}
});
