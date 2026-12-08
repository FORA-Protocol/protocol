// refusalReason ends on a cause chain that cycles back on itself. A chain of two errors,
// each the other's cause, is read to its end: with no refusal in it the answer is "", and
// with a refusal in it the answer is that refusal's token. The first error's cause is read
// through an accessor that counts its reads and throws after a few, so a read that loops
// round the cycle fails the test instead of blocking the worker.

import { describe } from "vitest";
import { RefusalError, refusalReason } from "../src/refusal.ts";
import { expect, test } from "./harness/test.ts";

/** `first`, once `first` and `second` are each the other's cause. Reading `first`'s cause
 * more than `limit` times throws. */
function cycle(first: Error, second: Error, limit = 3): Error {
	let reads = 0;
	Object.defineProperty(first, "cause", {
		configurable: true,
		get: () => {
			reads += 1;
			if (reads > limit) throw new Error("refusalReason read round the cycle again");
			return second;
		},
	});
	Object.defineProperty(second, "cause", { configurable: true, value: first });
	return first;
}

describe("refusalReason on a cause chain that cycles", () => {
	test("reads a cycle with no refusal in it as no token", () => {
		expect(refusalReason(cycle(new Error("a"), new Error("b")))).toBe("");
	});

	test("reads a cycle with a refusal in it as the refusal's token", () => {
		const refusal = new RefusalError("scheme_refused", "refused");
		expect(refusalReason(cycle(new Error("a"), refusal))).toBe("scheme_refused");
	});
});
