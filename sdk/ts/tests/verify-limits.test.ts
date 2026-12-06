// The limits of the single-signature server face that no option removes: the signature lifetime,
// the replay check, and the clock it reads a signature against.
//
// A request is signed live, over a window the test chooses, and verified by the face with a value a
// caller could pass to relax a limit. Every refusal is held to its reason token, and every limit has
// its control: the same request accepted just inside it, so the refusal is the limit's.

import { describe } from "vitest";
import acceptVectors from "../../go/helpers/testdata/verify-request-accept-vectors.json";
import negVectors from "../../go/helpers/testdata/verify-request-neg-vectors.json";
import { signRequest } from "../core/sign-request.ts";
import { type ReplayStore, verifyRequestServer } from "../core/verify-request.ts";
import { utf8Bytes } from "../src/base64url.ts";
import type { Agent } from "./harness/agent.ts";
import { NOT_A_BOUND } from "./harness/bounds.ts";
import type { NewClock } from "./harness/clocks.ts";
import { namedCases } from "./harness/corpus.ts";
import {
	directoryResolver,
	headersFor,
	memoryReplayStore,
	requestOfRow,
	type VerifyRequestRow,
} from "./harness/requests.ts";
import { expect, test } from "./harness/test.ts";
import { viewAs } from "./harness/view.ts";

const URL_ = "https://exchange.test/fora.v1.ExchangeService/ExecuteTransaction";
const BODY = utf8Bytes('{"ver":"1.0"}');
const DAY = 24 * 60 * 60;
const T = 1_700_000_000;
const acceptDoc = acceptVectors as { vectors: (VerifyRequestRow & { name: string; outcome?: string })[] };
const negDoc = negVectors as { vectors: (VerifyRequestRow & { name: string; outcome?: string })[] };

/** The face's verdict on a request signed for [created, expires] and verified at `now`. */
async function verdictOf(
	agent: Agent,
	clock: NewClock,
	window: { created: number; expires: number; now: number },
	options: { maxSignatureAge?: number | undefined; replayStore?: ReplayStore } = {},
) {
	const signed = await signRequest(agent.keys.private, {
		method: "POST",
		url: URL_,
		body: BODY,
		authorization: "",
		signatureAgent: agent.directoryUrl,
		keyid: agent.keyId,
		created: window.created,
		expires: window.expires,
	});
	return verifyRequestServer({
		method: "POST",
		url: URL_,
		body: BODY,
		headers: headersFor(signed),
		resolve: directoryResolver([{ directory: agent.directoryUrl, keyid: agent.keyId, pub: agent.keys.pub }]),
		replayStore: memoryReplayStore(),
		now: clock(window.now * 1000).unix,
		...options,
	});
}

describe("the signature lifetime no value raises", () => {
	// The signer refuses a window over five minutes, so the rows that pin the ceiling are the oracle's: a
	// window of exactly 24 hours, and one of 24 hours and a second.
	const [{ row: atCeiling }] = namedCases("verify-request-accept", acceptDoc.vectors, ["accept_lifetime_at_ceiling"]);
	const [{ row: overCeiling }] = namedCases("verify-request-neg", negDoc.vectors, ["neg_lifetime_over_ceiling"]);

	const verdictAt = (row: VerifyRequestRow, clock: NewClock, maxSignatureAge: number | undefined) =>
		verifyRequestServer({
			...requestOfRow(row, memoryReplayStore(), clock(row.now * 1000).unix),
			maxSignatureAge,
		});

	test("a window of exactly 24 hours is accepted: the control", async ({ clock }) => {
		expect((await verdictAt(atCeiling, clock, undefined)).valid).toBe(true);
	});

	for (const [what, maxSignatureAge] of [["undefined", undefined], ...NOT_A_BOUND, ["a week", 7 * DAY]] as const) {
		test(`${what}: a window of 24 hours and a second is refused as signature`, async ({ clock }) => {
			const verdict = await verdictAt(overCeiling, clock, maxSignatureAge);
			expect(verdict.valid).toBe(false);
			expect(verdict).toBeRefused("signature");
		});
	}

	test("a bound under the ceiling tightens it, inclusively", async ({ agent, clock }) => {
		const window = { created: T - 10, expires: T + 190, now: T }; // 200 seconds
		expect((await verdictOf(agent, clock, window, { maxSignatureAge: 200 })).valid).toBe(true);
		const verdict = await verdictOf(agent, clock, window, { maxSignatureAge: 199 });
		expect(verdict.valid).toBe(false);
		expect(verdict).toBeRefused("signature");
	});
});

describe("a signature may lead the verifier's clock by 300 seconds and no more", () => {
	test("created 300 seconds ahead is accepted, 301 is refused as signature", async ({ agent, clock }) => {
		expect((await verdictOf(agent, clock, { created: T + 300, expires: T + 600, now: T })).valid).toBe(true);
		const verdict = await verdictOf(agent, clock, { created: T + 301, expires: T + 600, now: T });
		expect(verdict).toBeRefused("signature");
	});
});

describe("the replay check of the single-signature face", () => {
	test("a request it already accepted is refused as replay", async ({ agent, clock }) => {
		const replayStore = memoryReplayStore();
		const window = { created: T - 10, expires: T + 290, now: T };
		expect((await verdictOf(agent, clock, window, { replayStore })).valid, "the control").toBe(true);
		const again = await verdictOf(agent, clock, window, { replayStore });
		expect(again.valid).toBe(false);
		expect(again).toBeRefused("replay");
	});

	test("the store keeps the nonce until the signature expires, a second at least", async ({ agent, clock }) => {
		const longer = memoryReplayStore();
		await verdictOf(agent, clock, { created: T - 10, expires: T + 290, now: T }, { replayStore: longer });
		// Expiry is inclusive to the second: a signature that expires at T + 290 is accepted until then.
		expect([...longer.kept.values()]).toEqual([291]);

		const lastSecond = memoryReplayStore();
		await verdictOf(agent, clock, { created: T - 10, expires: T, now: T }, { replayStore: lastSecond });
		expect([...lastSecond.kept.values()], "a nonce is kept for a second even on the signature's last").toEqual([1]);
	});

	test("a request refused for another reason records nothing", async ({ agent, clock }) => {
		const replayStore = memoryReplayStore();
		const verdict = await verdictOf(agent, clock, { created: T - 10, expires: T - 1, now: T }, { replayStore });
		expect(verdict).toBeRefused("signature");
		expect(replayStore.kept.size).toBe(0);
	});

	test("a face given no store is a programmer error, not a verdict", async ({ agent, clock }) => {
		await expect(
			verdictOf(
				agent,
				clock,
				{ created: T - 10, expires: T + 290, now: T },
				{ replayStore: viewAs<ReplayStore>(undefined) },
			),
		).rejects.toThrow(TypeError);
	});
});
