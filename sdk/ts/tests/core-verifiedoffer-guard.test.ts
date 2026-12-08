// sdk/ts/core VerifiedOffer guard, the TS mirror of the Go compile guard (sdk/go/core's
// VerifiedOffer comment states the guarantee). These tests check isVerifiedOffer at run
// time: it recognizes a VerifiedOffer the core minted, and not a hand-built object shaped
// like one, a value that is not an object, or a rejected offer, which has no way to become
// executable. verified-offer-copy.test.ts checks that a copy of a minted one is refused.
import { describe } from "vitest";
import { isVerifiedOffer } from "../core/verifier.ts";
import { strictVerifier } from "./harness/client.ts";
import { expect, test } from "./harness/test.ts";

describe("sdk/ts/core isVerifiedOffer recognizes only a minted VerifiedOffer, and rejected offers are not executable", () => {
	test("a hand-built VerifiedOffer-shaped object is NOT recognized", () => {
		const forged = { offer: { offer_id: "forged" } };
		expect(isVerifiedOffer(forged)).toBe(false);
	});

	test("a value that is not an object is NOT recognized", () => {
		for (const value of [undefined, null, 0, "offer", Symbol("offer")]) {
			expect(isVerifiedOffer(value), String(value)).toBe(false);
		}
	});

	test("a rejected offer is not a VerifiedOffer, and nothing turns it into one", async () => {
		// A doctored offer (no resolvable key) lands in rejected. It is visible, with its reason,
		// and not executable: the wrapper is not a VerifiedOffer, and carries no member that mints one.
		const verifier = strictVerifier(undefined); // no key → fail-closed reject
		const result = await verifier.sort([{ offer_id: "doctored", exchange: "x" }]);
		expect(result.verified).toEqual([]);
		expect(result.rejected).toHaveLength(1);

		const rejected = result.rejected[0];
		if (!rejected) throw new Error("expected one rejected offer");
		expect(isVerifiedOffer(rejected)).toBe(false);
		expect(Object.keys(rejected).sort()).toEqual(["offer", "reason", "token"]);
		expect(rejected.reason).toContain("no offer-signing key");
	});
});
