import { describe } from "vitest";
import vectors from "../../go/helpers/testdata/request-acceptance-vectors.json";
import { requestAcceptancePayload, signRequestAcceptance, verifyRequestAcceptance } from "../src/acceptance.ts";
import { requestInput } from "./harness/acceptance.ts";
import { ACCEPTED, rowRefusal } from "./harness/corpus.ts";
import { importVerifyKey } from "./harness/keys.ts";
import { expect, test } from "./harness/test.ts";
import { present } from "./harness/view.ts";

describe("request acceptance matches the Go oracle", () => {
	for (const vector of vectors.vectors) {
		const input = requestInput(vector);

		test(`${vector.name}: canonical bytes and signature`, async ({ keys }) => {
			expect(vector.outcome).toBe(ACCEPTED);
			expect(new TextDecoder().decode(requestAcceptancePayload(input))).toBe(vector.canonical_jcs);
			expect(await signRequestAcceptance(input, (await keys.fromSeed(vector.seed_hex)).private)).toBe(
				vector.signature_hex,
			);
			expect(await verifyRequestAcceptance(input, vector.signature_hex, await importVerifyKey(vector.pubkey_b64))).toBe(
				true,
			);
		});
	}

	// The request acceptance names the requester under the same rule as the offer
	// acceptance: the canonicalizer and the signer throw, and the verifier answers false
	// although the recorded signature verifies over the recorded bytes.
	test("refused vectors cover each requester field", () => {
		expect(vectors.refused.map((v) => v.empty).sort()).toEqual(["requester_domain", "requester_id"]);
	});

	for (const vector of vectors.refused) {
		const input = requestInput(vector);

		test(`${vector.name}: a payload naming an empty requester is refused`, async ({ keys }) => {
			expect((vector as Record<string, unknown>)[vector.empty]).toBe("");
			expect(() => requestAcceptancePayload(input)).toBeRefused(rowRefusal(vector.outcome));
			await expect(signRequestAcceptance(input, (await keys.fromSeed(vector.seed_hex)).private)).rejects.toBeRefused(
				rowRefusal(vector.outcome),
			);
			expect(await verifyRequestAcceptance(input, vector.signature_hex, await importVerifyKey(vector.pubkey_b64))).toBe(
				false,
			);
		});
	}

	test("signs item order", async () => {
		const vector = present(vectors.vectors[0], "the first vector");
		const input = requestInput({ ...vector, items: [...vector.items].reverse() });
		expect(await verifyRequestAcceptance(input, vector.signature_hex, await importVerifyKey(vector.pubkey_b64))).toBe(
			false,
		);
	});
});
