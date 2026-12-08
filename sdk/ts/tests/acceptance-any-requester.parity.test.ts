// The harness's acceptance signers that admit an empty requester (tests/harness/acceptance.ts).
//
// They must reproduce byte for byte what the shared corpora record for "a signer without
// the check", answer exactly as the signers they twin for every other input, and produce
// nothing the SDK's verifiers accept. The SDK ships no such signer: a verifier's refusal of an
// empty requester is tested with these, or with the canonical bytes the corpora's `refused` lists record.
import { describe } from "vitest";
import acceptanceVectors from "../../go/helpers/testdata/acceptance-vectors.json";
import requestVectors from "../../go/helpers/testdata/request-acceptance-vectors.json";
import {
	acceptancePayload,
	requestAcceptancePayload,
	signOfferAcceptance,
	signRequestAcceptance,
	verifyOfferAcceptance,
	verifyRequestAcceptance,
} from "../src/acceptance.ts";
import {
	type AcceptanceRequester,
	type AcceptanceSigned,
	acceptancePayloadAnyRequester,
	expectTheRecordedSignatureVerifies,
	offerInput,
	requestAcceptancePayloadAnyRequester,
	requestInput,
	signOfferAcceptanceAnyRequester,
	signRequestAcceptanceAnyRequester,
} from "./harness/acceptance.ts";
import { AGENT_REQUESTER } from "./harness/agent.ts";
import { thrown } from "./harness/client.ts";
import { importVerifyKey } from "./harness/keys.ts";
import { expect, test } from "./harness/test.ts";
import { viewAs } from "./harness/view.ts";

type OfferRow = AcceptanceRequester & AcceptanceSigned & { name: string; empty?: string; offer_sig: string };
type RequestRow = AcceptanceRequester &
	AcceptanceSigned & { name: string; empty?: string; items: { offer_sig: string; exchange: string }[] };

const offers = acceptanceVectors as { vectors: OfferRow[]; refused: OfferRow[] };
const requests = viewAs<{ vectors: RequestRow[]; refused: RequestRow[] }>(requestVectors);

const text = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

describe("the refused rows are reproduced", () => {
	for (const row of offers.refused) {
		test(`offer acceptance ${row.name}`, async ({ keys }) => {
			const input = offerInput(row);
			expect(text(acceptancePayloadAnyRequester(input))).toBe(row.canonical_jcs);
			expect(await signOfferAcceptanceAnyRequester(input, (await keys.fromSeed(row.seed_hex)).private)).toBe(
				row.signature_hex,
			);
			await expectTheRecordedSignatureVerifies(row);
			// The protocol's own canonicalizer and verifier refuse the same bytes.
			expect(() => acceptancePayload(input)).toThrow(/empty requester/);
			expect(await verifyOfferAcceptance(input, row.signature_hex, await importVerifyKey(row.pubkey_b64))).toBe(false);
		});
	}
	for (const row of requests.refused) {
		test(`request acceptance ${row.name}`, async ({ keys }) => {
			const input = requestInput(row);
			expect(text(requestAcceptancePayloadAnyRequester(input))).toBe(row.canonical_jcs);
			expect(await signRequestAcceptanceAnyRequester(input, (await keys.fromSeed(row.seed_hex)).private)).toBe(
				row.signature_hex,
			);
			await expectTheRecordedSignatureVerifies(row);
			expect(() => requestAcceptancePayload(input)).toThrow(/empty requester/);
			expect(await verifyRequestAcceptance(input, row.signature_hex, await importVerifyKey(row.pubkey_b64))).toBe(
				false,
			);
		});
	}

	test("cover both requester fields", () => {
		for (const doc of [offers, requests]) {
			expect(new Set(doc.refused.map((r) => r.empty))).toEqual(new Set(["requester_id", "requester_domain"]));
		}
	});
});

describe("on a named requester the twins are the signers", () => {
	for (const row of offers.vectors) {
		test(`offer acceptance ${row.name}`, async ({ keys }) => {
			const input = offerInput(row);
			const key = (await keys.fromSeed(row.seed_hex)).private;
			expect(text(acceptancePayloadAnyRequester(input))).toBe(text(acceptancePayload(input)));
			expect(await signOfferAcceptanceAnyRequester(input, key)).toBe(await signOfferAcceptance(input, key));
		});
	}
	for (const row of requests.vectors) {
		test(`request acceptance ${row.name}`, async ({ keys }) => {
			const input = requestInput(row);
			const key = (await keys.fromSeed(row.seed_hex)).private;
			expect(text(requestAcceptancePayloadAnyRequester(input))).toBe(text(requestAcceptancePayload(input)));
			expect(await signRequestAcceptanceAnyRequester(input, key)).toBe(await signRequestAcceptance(input, key));
		});
	}
});

describe("every other refusal is the signers'", () => {
	const named = { requesterId: AGENT_REQUESTER.id, requesterDomain: AGENT_REQUESTER.domain, idempotencyKey: "i" };
	const errorOf = (run: () => unknown): string => thrown(run, Error).message;
	for (const input of [
		{ ...named, offerSig: "" },
		// An unsigned offer is refused before the requester is looked at, by both.
		{ ...named, offerSig: "", requesterId: "" },
	]) {
		test(`offer acceptance ${JSON.stringify(input)}`, () => {
			expect(errorOf(() => acceptancePayloadAnyRequester(input))).toBe(errorOf(() => acceptancePayload(input)));
		});
	}
	for (const items of [
		[],
		[{ offerSig: "", exchange: "one.example" }],
		[{ offerSig: "sig", exchange: "" }],
		[
			{ offerSig: "sig", exchange: "one.example" },
			{ offerSig: "", exchange: "" },
		],
	]) {
		test(`request acceptance ${JSON.stringify(items)}`, () => {
			const input = { ...named, items };
			expect(errorOf(() => requestAcceptancePayloadAnyRequester(input))).toBe(
				errorOf(() => requestAcceptancePayload(input)),
			);
		});
	}
	test("past an empty requester, the next refusal is the signer's next", () => {
		expect(() => requestAcceptancePayloadAnyRequester({ ...named, requesterId: "", items: [] })).toThrow(
			new Error("fora/acceptance: request acceptance requires at least one item"),
		);
	});
});
