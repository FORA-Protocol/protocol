// The TypeScript signed-URL verifier's own verdict, on the URLs of the signed-URL corpus.
//
// These tests take a row's URL and key as inputs and verify it under another clock or
// another resolver than the row's. They check this port's verdict there, not the row's
// recorded outcome: the replay in signedurl-pop.parity.test.ts does that. The Go verifier
// takes a key, not a resolver, and returns no verdict fields on a refusal, so no row
// records what these tests check. Rows come from casesWithOutcome, which leaves out a row
// this port's expected-failure file lists.
import { describe, expect, it } from "vitest";
import signedUrlVectors from "../../go/helpers/testdata/signedurl-vectors.json";
import { verifyEd25519SignedUrl } from "../src/verify.ts";
import { ACCEPTED, casesWithOutcome, outcomeOf } from "./corpus-harness.ts";
import { importVerifyKey, recordingKeyResolver } from "./wba-fixtures.ts";

const accepted = casesWithOutcome("signedurl", signedUrlVectors, ACCEPTED);
const expired = casesWithOutcome("signedurl", signedUrlVectors, "refused:expired");
const refusedBeforeExpiry = [...new Set(signedUrlVectors.map((v) => v.outcome))]
	.filter((outcome) => outcome !== ACCEPTED && outcome !== "refused:expired")
	.sort()
	.flatMap((outcome) => casesWithOutcome("signedurl", signedUrlVectors, outcome));
// A clock past the exp of every row, in milliseconds.
const pastExpMs = (Math.max(...signedUrlVectors.map((v) => v.exp_unix)) + 1) * 1000;

describe("sdk/ts signed-URL verify: the verdict on corpus URLs under another clock or resolver", () => {
	it("the rows hold a bound accepted URL, an expired URL and a signature mismatch", () => {
		// The tests below take their rows from these three selections.
		expect(accepted.some(({ row }) => row.agent_id !== "")).toBe(true);
		expect(expired.length).toBeGreaterThan(0);
		expect(refusedBeforeExpiry.map(({ row }) => row.outcome)).toContain("refused:signature_mismatch");
	});

	// Expiry is checked last, so a refusal by an earlier check does not become expired.
	for (const { pointer, row: v } of refusedBeforeExpiry) {
		it(`a URL refused before expiry keeps its refusal past its exp (URL of ${pointer})`, async () => {
			const pub = await importVerifyKey(v.pub_b64url);
			const res = await verifyEd25519SignedUrl(v.signed_url, {
				now: () => pastExpMs,
				resolveKey: async (kid: string | undefined) => (kid === v.kid ? pub : undefined),
			});
			expect(outcomeOf(res.valid, res.reason)).toBe(v.outcome);
		});
	}

	for (const { pointer, row: v } of accepted) {
		it(`an accepted URL past its exp is expired and carries kid and agentId (URL of ${pointer})`, async () => {
			const pub = await importVerifyKey(v.pub_b64url);
			const res = await verifyEd25519SignedUrl(v.signed_url, { now: () => pastExpMs, resolveKey: async () => pub });
			expect([res.reason, res.expired]).toEqual(["expired", true]);
			expect(res.kid).toBe(v.kid);
			expect(res.agentId).toBe(v.agent_id === "" ? undefined : v.agent_id);
		});
	}

	for (const { pointer, row: v } of expired) {
		it(`an expired URL whose kid resolves to no key is a signature_mismatch (URL of ${pointer})`, async () => {
			const resolver = recordingKeyResolver<CryptoKey>(() => undefined);
			const res = await verifyEd25519SignedUrl(v.signed_url, {
				now: () => v.now_unix * 1000,
				resolveKey: resolver.resolveKey,
			});
			expect(resolver.asked).toEqual([v.kid]);
			expect(outcomeOf(res.valid, res.reason)).toBe("refused:signature_mismatch");
			expect(res.expired).toBe(false);
		});

		it(`an expired URL rejects with what its resolver throws (URL of ${pointer})`, async () => {
			const down = new Error(`resolver down for ${pointer}`);
			const resolver = recordingKeyResolver<CryptoKey>(() => {
				throw down;
			});
			const call = verifyEd25519SignedUrl(v.signed_url, {
				now: () => v.now_unix * 1000,
				resolveKey: resolver.resolveKey,
			});
			await expect(call).rejects.toBe(down);
			expect(resolver.asked).toEqual([v.kid]);
		});
	}
});
