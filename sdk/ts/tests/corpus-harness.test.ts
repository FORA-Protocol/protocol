// The corpus harness decides what a replay asserts; these tests pin those decisions.
//
// If the harness ignored an expected-failure entry, a replay would assert the row's own
// outcome; if it compared a listed row's own result columns, a correct entry would fail.
import { describe, expect, it } from "vitest";
import popVectors from "../../go/helpers/testdata/pop-vectors.json";
import signedUrlVectors from "../../go/helpers/testdata/signedurl-vectors.json";
import activeKeyVectors from "../../go/resolvers/testdata/active-ed25519-key-vectors.json";
import {
	ACCEPTED,
	cases,
	casesWithOutcome,
	expectedOutcome,
	namedCases,
	outcomeOf,
	ownResultApplies,
} from "./harness/corpus.ts";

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

	it("cases names a row by the registry's row key when that key is not name", () => {
		// active-ed25519-key rows carry no name: the registry keys them by label.
		const rows = activeKeyVectors.vectors;
		expect(rows.some((v) => "name" in v)).toBe(false);
		expect(cases("active-ed25519-key", rows).map((c) => c.pointer)).toEqual(
			rows.map((v) => `active-ed25519-key#${v.label}`),
		);
	});

	it("namedCases returns the named rows in order and refuses a name with no row", () => {
		expect(namedCases("pop", popVectors, ["expired", "valid"]).map((c) => c.pointer)).toEqual([
			"pop#expired",
			"pop#valid",
		]);
		expect(() => namedCases("pop", popVectors, ["no_such_row"])).toThrow("pop#no_such_row is not a row");
	});

	it("casesWithOutcome keeps the unlisted rows with that outcome", () => {
		const refusedExpired = signedUrlVectors
			.filter((v) => v.outcome === "refused:expired")
			.map((v) => `signedurl#${v.name}`);
		expect(refusedExpired).toContain("signedurl#expired");
		expect(casesWithOutcome("signedurl", signedUrlVectors, "refused:expired", entries).map((c) => c.pointer)).toEqual(
			refusedExpired.filter((p) => p !== "signedurl#expired"),
		);
	});

	it("cases refuses a row of another corpus under a shared name", () => {
		// pop#expired and signedurl#expired share the name, so only the content tells them apart.
		const popExpired = popVectors.filter((v) => v.name === "expired");
		expect(popExpired).toHaveLength(1);
		expect(signedUrlVectors.some((v) => v.name === "expired")).toBe(true);
		expect(() => cases("signedurl", popExpired)).toThrow("signedurl#expired is not a row");
	});

	it("cases refuses rows of another corpus", () => {
		expect(() => cases("signedurl", popVectors)).toThrow("is not a row of the corpus the registry names");
	});
});
