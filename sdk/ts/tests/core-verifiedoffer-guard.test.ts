// sdk/ts/core VerifiedOffer guard, the TS mirror of the Go compile guard (sdk/go/core's
// VerifiedOffer comment states the guarantee). These tests check isVerifiedOffer at run
// time: it recognizes a VerifiedOffer the core minted, and not a hand-built object shaped
// like one, a value that is not an object, or a rejected offer, which becomes executable
// only through the explicit .unsafe() escape. verified-offer-copy.test.ts checks that a
// copy of a minted one is refused.
import { describe } from "vitest";
import { isVerifiedOffer } from "../core/verifier.ts";
import { strictVerifier } from "./harness/client.ts";
import { expect, test } from "./harness/test.ts";

describe("sdk/ts/core isVerifiedOffer recognizes only a minted VerifiedOffer, and rejected offers need .unsafe()", () => {
	test("a hand-built VerifiedOffer-shaped object is NOT recognized", () => {
		const forged = { offer: { offer_id: "forged" } };
		expect(isVerifiedOffer(forged)).toBe(false);
	});

	test("a value that is not an object is NOT recognized", () => {
		for (const value of [undefined, null, 0, "offer", Symbol("offer")]) {
			expect(isVerifiedOffer(value), String(value)).toBe(false);
		}
	});

	test("a rejected offer requires explicit .unsafe() to yield an executable VerifiedOffer", async () => {
		// A doctored offer (no resolvable key) lands in rejected under Strict. It is
		// visible but NOT directly executable; only .unsafe() mints a VerifiedOffer.
		const verifier = strictVerifier(undefined); // no key → fail-closed reject
		const result = await verifier.sort([{ offer_id: "doctored", exchange: "x" }]);
		expect(result.rejected).toHaveLength(1);

		const rejected = result.rejected[0];
		if (!rejected) throw new Error("expected one rejected offer");
		// The mint that only the escape hatch performs:
		const forced = rejected.unsafe();
		expect(isVerifiedOffer(forced)).toBe(true);
		// And the rejected wrapper itself is NOT a VerifiedOffer.
		expect(isVerifiedOffer(rejected)).toBe(false);
	});
});
