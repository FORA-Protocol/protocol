// sdk/ts/core VerifiedOffer guard, the TS mirror of the Go compile guard (sdk/go/core's
// VerifiedOffer comment states the guarantee). These tests check isVerifiedOffer at run
// time: it recognizes a VerifiedOffer the core minted, and not a hand-built object shaped
// like one, a copy of a minted one (a spread, or a clone that keeps its prototype) or a
// rejected offer, which becomes executable only through the explicit .unsafe() escape.
import { describe, expect, it } from "vitest";
import { isVerifiedOffer } from "../core/verifier.ts";
import { strictVerifier, unverifiedOffer } from "./harness/client.ts";

// TYPE-GUARD NOTE (enforced by tsc --strict, not by these tests):
// `execute(offer: VerifiedOffer)` accepts ONLY the branded type. The following,
// were it uncommented, MUST be a compile error — a literal cannot carry the brand,
// because the brand Symbol is module-private to sdk/ts/core:
//   const forged = { offer: {} } as VerifiedOffer;  // ← tsc error: missing brand
// We do NOT write that as a live compile-failure test (wrong-reason red); this note
// pins the intent and the CI `tsc --strict` job is the enforcer.

describe("sdk/ts/core isVerifiedOffer recognizes only a minted VerifiedOffer, and rejected offers need .unsafe()", () => {
	it("a hand-built VerifiedOffer-shaped object is NOT recognized", () => {
		const forged = { offer: { offer_id: "forged" } };
		expect(isVerifiedOffer(forged)).toBe(false);
	});

	it("a minted VerifiedOffer is recognized, and a copy of it is NOT", async () => {
		const minted = await unverifiedOffer({ offer_id: "minted" });
		expect(isVerifiedOffer(minted)).toBe(true);
		expect(isVerifiedOffer({ ...minted })).toBe(false);
		expect(isVerifiedOffer(Object.assign(Object.create(Object.getPrototypeOf(minted)), minted))).toBe(false);
	});

	it("a rejected offer requires explicit .unsafe() to yield an executable VerifiedOffer", async () => {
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
