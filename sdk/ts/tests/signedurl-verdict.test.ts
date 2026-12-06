// The TypeScript signed-URL verifier's verdict on the signed-URL corpus URLs.
import { describe } from "vitest";
import signedUrlVectors from "../../go/helpers/testdata/signedurl-vectors.json";
import { verifyEd25519SignedUrl } from "../src/verify.ts";
import { ACCEPTED, casesWithOutcome, outcomeOf } from "./harness/corpus.ts";
import { b64urlToBytes } from "./harness/keys.ts";
import { recordingKeyResolver, verifySignedUrlRow } from "./harness/requests.ts";
import { expect, test } from "./harness/test.ts";

const accepted = casesWithOutcome("signedurl", signedUrlVectors, ACCEPTED);
const expired = casesWithOutcome("signedurl", signedUrlVectors, "refused:expired");
const refusedBeforeExpiry = [...new Set(signedUrlVectors.map((v) => v.outcome))]
	.filter((outcome) => outcome !== ACCEPTED && outcome !== "refused:expired")
	.sort()
	.flatMap((outcome) => casesWithOutcome("signedurl", signedUrlVectors, outcome));
// A clock past the exp of every row, in milliseconds.
const pastExpMs = (Math.max(...signedUrlVectors.map((v) => v.exp_unix)) + 1) * 1000;

describe("sdk/ts signed-URL verify: the verdict on corpus URLs", () => {
	test("the rows hold a bound accepted URL, an expired URL and a signature mismatch", () => {
		expect(accepted.some(({ row }) => row.agent_id !== "")).toBe(true);
		expect(expired.length).toBeGreaterThan(0);
		expect(refusedBeforeExpiry.map(({ row }) => row.outcome)).toContain("refused:signature_mismatch");
	});

	test.for(refusedBeforeExpiry)("a URL refused before expiry keeps its refusal past its exp (URL of $pointer)", async ({
		row: v,
	}) => {
		const res = await verifySignedUrlRow(v, pastExpMs);
		expect(outcomeOf(res.valid, res.reason)).toBe(v.outcome);
		expect(res.expired).toBe(false);
	});

	test.for(accepted)("an accepted URL carries kid and agentId at its clock and past its exp (URL of $pointer)", async ({
		row: v,
	}) => {
		const accepted = await verifySignedUrlRow(v, v.now_unix * 1000);
		const expired = await verifySignedUrlRow(v, pastExpMs);
		expect([accepted.valid, expired.reason, expired.expired]).toEqual([true, "expired", true]);
		for (const res of [accepted, expired]) {
			expect(res.kid).toBe(v.kid);
			expect(res.agentId).toBe(v.agent_id === "" ? undefined : v.agent_id);
		}
	});

	test.for(expired)("an expired URL whose kid resolves to no key is a signature_mismatch (URL of $pointer)", async ({
		row: v,
	}, { clock }) => {
		const resolver = recordingKeyResolver(() => undefined);
		const res = await verifyEd25519SignedUrl(v.signed_url, {
			now: clock(v.now_unix * 1000).now,
			resolveKey: resolver.resolveKey,
		});
		expect(resolver.asked).toEqual([v.kid]);
		expect(outcomeOf(res.valid, res.reason)).toBe("refused:signature_mismatch");
		expect(res.expired).toBe(false);
	});

	test.for(expired)("an expired URL rejects with what its resolver throws (URL of $pointer)", async ({
		pointer,
		row: v,
	}, { clock }) => {
		const down = new Error(`resolver down for ${pointer}`);
		const resolver = recordingKeyResolver(() => {
			throw down;
		});
		const call = verifyEd25519SignedUrl(v.signed_url, {
			now: clock(v.now_unix * 1000).now,
			resolveKey: resolver.resolveKey,
		});
		await expect(call).rejects.toBe(down);
		expect(resolver.asked).toEqual([v.kid]);
	});

	// The verifier takes the signer's raw 32-byte key from the resolver, and nothing else is a key.
	test.for(accepted.slice(0, 1))("a key that is not 32 bytes is no key: signature_mismatch (URL of $pointer)", async ({
		row: v,
	}, { clock }) => {
		const real = b64urlToBytes(v.pub_b64url);
		for (const key of [real.slice(0, 31), new Uint8Array(33).fill(1) as Uint8Array<ArrayBuffer>, new Uint8Array(0)]) {
			const res = await verifyEd25519SignedUrl(v.signed_url, {
				now: clock(v.now_unix * 1000).now,
				resolveKey: async () => key as Uint8Array<ArrayBuffer>,
			});
			expect(outcomeOf(res.valid, res.reason), `${key.length} bytes`).toBe("refused:signature_mismatch");
		}
		// The control: the row's own key verifies the same URL at the same clock.
		const ok = await verifyEd25519SignedUrl(v.signed_url, {
			now: clock(v.now_unix * 1000).now,
			resolveKey: async () => real,
		});
		expect(ok.valid).toBe(true);
	});
});
