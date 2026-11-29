// The corpus harness decides what a replay asserts; these tests pin those decisions.
//
// A replay passes through corpus-harness.ts for every row, so a harness that ignored an
// expected-failure entry, or compared a listed row's own result columns, would let every
// replay pass. Each test drives one decision with an entry map it supplies.
import { describe, expect, it } from "vitest";
import popVectors from "../../go/helpers/testdata/pop-vectors.json";
import signedUrlVectors from "../../go/helpers/testdata/signedurl-vectors.json";
import { ACCEPTED, cases, expectedOutcome, outcomeOf, ownResultApplies } from "./corpus-harness.ts";

const entries = new Map([["signedurl#expired", "refused:signature_mismatch"]]);

describe("the corpus harness", () => {
	it("a listed row asserts its entry and not its own result", () => {
		expect(expectedOutcome("signedurl#expired", "refused:expired", entries)).toBe("refused:signature_mismatch");
		expect(ownResultApplies("signedurl#expired", entries)).toBe(false);
	});

	it("an unlisted row asserts its own outcome and result", () => {
		expect(expectedOutcome("signedurl#missing_sig", "refused:missing_sig", entries)).toBe("refused:missing_sig");
		expect(ownResultApplies("signedurl#missing_sig", entries)).toBe(true);
	});

	it("outcomeOf renders the one format", () => {
		expect(outcomeOf(true)).toBe(ACCEPTED);
		expect(outcomeOf(false, "expired")).toBe("refused:expired");
		expect(outcomeOf(false)).toBe("refused:");
	});

	it("cases names each row by its pointer", () => {
		expect(cases("signedurl", signedUrlVectors).map((c) => c.pointer)).toEqual(
			signedUrlVectors.map((v) => `signedurl#${v.name}`),
		);
	});

	it("cases refuses rows of another corpus", () => {
		expect(() => cases("signedurl", popVectors)).toThrow("is not a row of the corpus the registry names");
	});
});
