// The limits of the multi-signature server face that no option removes: the hop budget, the
// signature lifetime and the replay check.
//
// Each case drives a row of the multisig-chain corpus through the face with a value a caller could pass
// to relax a limit, and holds the refusal to its reason token. The rows that pin the limits at their
// defaults are replayed in multisig-chain.parity.test.ts.

import { describe } from "vitest";
import multisigVectors from "../../go/helpers/testdata/multisig-chain-vectors.json";
import type { ReplayStore } from "../core/verify-request.ts";
import { NOT_A_BOUND } from "./harness/bounds.ts";
import { namedCases } from "./harness/corpus.ts";
import { headersFor, type MultisigChainVector, memoryReplayStore, verifyChain as verify } from "./harness/requests.ts";
import { expect, test } from "./harness/test.ts";
import { viewAs } from "./harness/view.ts";

const doc = multisigVectors as { vectors: MultisigChainVector[] };
const byName = (n: string): MultisigChainVector => namedCases("multisig-chain", doc.vectors, [n])[0].row;

// A value that is no bound is the default one: an Exchange that publishes no hop budget gets 8, not
// "no limit". A positive value is the Exchange's published budget and may be larger.
describe("the hop budget no value removes", () => {
	const NINE = byName("default_budget_nine");

	for (const [what, maxSignatures] of [
		["undefined", undefined],
		...NOT_A_BOUND,
		["a fraction below one", 0.5],
	] as const) {
		test(`${what}: a request of nine signatures is refused as hop_budget`, async ({ clock }) => {
			const verdict = await verify(NINE, clock, headersFor(NINE), { maxSignatures });
			expect(verdict.valid).toBe(false);
			expect(verdict).toBeRefused("hop_budget");
		});
	}

	test("a published budget of nine accepts the same request: the control that nine is the only fault", async ({
		clock,
	}) => {
		const verdict = await verify(NINE, clock, headersFor(NINE), { maxSignatures: 9 });
		expect(verdict.reason, "refused for something other than the budget").not.toBe("hop_budget");
	});
});

// The lifetime ceiling is 24 hours whatever a caller passes: a value can only tighten it.
describe("the signature lifetime no value raises", () => {
	const OVER = byName("lifetime_over_ceiling");

	for (const [what, maxSignatureAge] of [
		["undefined", undefined],
		...NOT_A_BOUND,
		["a week", 7 * 24 * 60 * 60],
	] as const) {
		test(`${what}: a window of 24 hours and a second is refused as signature`, async ({ clock }) => {
			expect(OVER.expires - OVER.created).toBe(24 * 60 * 60 + 1);
			const verdict = await verify(OVER, clock, headersFor(OVER), { maxSignatureAge });
			expect(verdict.valid).toBe(false);
			expect(verdict).toBeRefused("signature");
		});
	}
});

// The replay check runs over every signature, in two phases, so a request refused part-way never burns
// the nonces of its other signatures, and the store is told how long to keep each.
describe("the replay check of the multisig face", () => {
	const TWO = byName("positive_covering_two_origin_form");

	test("a request it already accepted is refused as replay, and a missing store is a programmer error", async ({
		clock,
	}) => {
		const store = memoryReplayStore();
		const first = await verify(TWO, clock, headersFor(TWO), { replayStore: store });
		expect(first.valid, "the control: the first presentation is accepted").toBe(true);
		const again = await verify(TWO, clock, headersFor(TWO), { replayStore: store });
		expect(again.valid).toBe(false);
		expect(again).toBeRefused("replay");

		await expect(verify(TWO, clock, headersFor(TWO), { replayStore: viewAs<ReplayStore>(undefined) })).rejects.toThrow(
			TypeError,
		);
	});

	test("the store keeps each nonce until its signature expires", async ({ clock }) => {
		const store = memoryReplayStore();
		await verify(TWO, clock, headersFor(TWO), { replayStore: store });
		const now = Math.floor((TWO.created + TWO.expires) / 2);
		expect([...store.kept.values()]).toEqual([TWO.expires - now + 1, TWO.expires - now + 1]);
	});

	test("a request refused for a replay of its last signature burns the nonce of no other", async ({ clock }) => {
		const learn = memoryReplayStore();
		await verify(TWO, clock, headersFor(TWO), { replayStore: learn });
		const [firstNonce, lastNonce] = [...learn.kept.keys()];
		if (firstNonce === undefined || lastNonce === undefined) throw new Error("the request left two nonces");

		const store = memoryReplayStore();
		await store.seenOrAdd(lastNonce, 60); // the last signature was seen before
		store.kept.clear();
		const verdict = await verify(TWO, clock, headersFor(TWO), { replayStore: store });
		expect(verdict).toBeRefused("replay");
		expect(await store.seenNonce(firstNonce), "the first signature's nonce was burned by a refused request").toBe(
			false,
		);
		expect([...store.kept.keys()]).toEqual([]);
	});
});
