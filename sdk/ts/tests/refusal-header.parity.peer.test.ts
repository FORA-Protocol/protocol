// Replay of the refusal-header corpus's delivery rows (refusal-header-vectors.json) against
// a live edge (tests/peernet.ts). The delivery fetch dials through the SSRF guard, so each
// row's answer is served by a peer the fetch reaches through its own guarded dispatcher,
// trusting the run's test CA. The RPC rows, and what the corpus pins, are in
// refusal-header.parity.test.ts.

import { describe, expect, it } from "vitest";

import { caughtAsync } from "./call-errors.ts";
import { deliveredFrom, servePeer } from "./peernet.ts";
import { answering, expectRecordedFields, rows } from "./refusal-header-rows.ts";

describe("refusal-header corpus, delivery rows", () => {
	for (const row of rows.filter((r) => r.leg === "content")) {
		it(row.name, async () => {
			const edge = await servePeer(answering(row));
			const err = await caughtAsync(() => deliveredFrom(edge, "/doc"));
			expect(edge.paths(), "the fetch never reached the edge").toEqual(["/doc"]);
			expectRecordedFields(err, row);
		});
	}
});
