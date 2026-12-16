// The corpus harness decides what a replay asserts; these tests pin those decisions.
//
// If the harness ignored an expected-failure entry, a replay would assert the row's own
// outcome; if it compared a listed row's own result columns, a correct entry would fail.
import { describe } from "vitest";
import popVectors from "../../go/helpers/testdata/pop-vectors.json";
import signedUrlVectors from "../../go/helpers/testdata/signedurl-vectors.json";
import activeKeyVectors from "../../go/resolvers/testdata/active-ed25519-key-vectors.json";
import { RefusalError } from "../src/refusal.ts";
import {
	ACCEPTED,
	callOutcome,
	cases,
	casesWithOutcome,
	expectedOutcome,
	namedCases,
	outcomeOf,
	ownResultApplies,
	refusalOutcome,
	runOutcome,
} from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";

const entries = new Map([["signedurl#expired", "refused:signature_mismatch"]]);

describe("the corpus harness", () => {
	test("a listed row asserts its entry and not its own result", () => {
		expect(expectedOutcome("signedurl#expired", "refused:expired", entries)).toBe("refused:signature_mismatch");
		expect(ownResultApplies("signedurl#expired", entries)).toBe(false);
	});

	test("an unlisted row asserts its own outcome and result", () => {
		expect(expectedOutcome("signedurl#missing_sig", "refused:missing_sig", entries)).toBe("refused:missing_sig");
		expect(ownResultApplies("signedurl#missing_sig", entries)).toBe(true);
	});

	test("outcomeOf renders the one format", () => {
		expect(outcomeOf(true)).toBe(ACCEPTED);
		expect(outcomeOf(false, "expired")).toBe("refused:expired");
		expect(outcomeOf(false)).toBe("refused:");
	});

	test("cases names each row by its pointer", () => {
		expect(cases("signedurl", signedUrlVectors).map((c) => c.pointer)).toEqual(
			signedUrlVectors.map((v) => `signedurl#${v.name}`),
		);
	});

	test("cases names a row by the registry's row key when that key is not name", () => {
		// active-ed25519-key rows carry no name: the registry keys them by label.
		const rows = activeKeyVectors.vectors;
		expect(rows.some((v) => "name" in v)).toBe(false);
		expect(cases("active-ed25519-key", rows).map((c) => c.pointer)).toEqual(
			rows.map((v) => `active-ed25519-key#${v.label}`),
		);
	});

	test("namedCases returns the named rows in order and refuses a name with no row", () => {
		expect(namedCases("pop", popVectors, ["expired", "valid"]).map((c) => c.pointer)).toEqual([
			"pop#expired",
			"pop#valid",
		]);
		expect(() => namedCases("pop", popVectors, ["no_such_row"])).toThrow("pop#no_such_row is not a row");
	});

	test("casesWithOutcome keeps the unlisted rows with that outcome", () => {
		const refusedExpired = signedUrlVectors
			.filter((v) => v.outcome === "refused:expired")
			.map((v) => `signedurl#${v.name}`);
		expect(refusedExpired).toContain("signedurl#expired");
		expect(casesWithOutcome("signedurl", signedUrlVectors, "refused:expired", entries).map((c) => c.pointer)).toEqual(
			refusedExpired.filter((p) => p !== "signedurl#expired"),
		);
	});

	test("cases refuses a row of another corpus under a shared name", () => {
		// pop#expired and signedurl#expired share the name, so only the content tells them apart.
		const popExpired = popVectors.filter((v) => v.name === "expired");
		expect(popExpired).toHaveLength(1);
		expect(signedUrlVectors.some((v) => v.name === "expired")).toBe(true);
		expect(() => cases("signedurl", popExpired)).toThrow("signedurl#expired is not a row");
	});

	test("cases refuses rows of another corpus", () => {
		expect(() => cases("signedurl", popVectors)).toThrow("is not a row of the corpus the registry names");
	});
});

describe("the outcome of a call", () => {
	test("any failure is a refusal, and one with no token matches no row", async () => {
		const refusal = new RefusalError("expired", "the key's window has ended");
		const plain = new TypeError("not a refusal");
		expect(refusalOutcome(undefined)).toBe(ACCEPTED);
		expect(refusalOutcome(refusal)).toBe("refused:expired");
		expect(refusalOutcome(plain)).toBe("refused:");
		expect(runOutcome(() => 7)).toBe(ACCEPTED);
		expect(
			runOutcome(() => {
				throw plain;
			}),
		).toBe("refused:");
		expect(await callOutcome(async () => 7)).toEqual({ outcome: ACCEPTED, value: 7 });
		expect(await callOutcome(() => Promise.reject(refusal))).toEqual({ outcome: "refused:expired", failure: refusal });
		expect(await callOutcome(() => Promise.reject(plain))).toEqual({ outcome: "refused:", failure: plain });
	});
});
