// Purchase-refusal parity (TypeScript side): replay of the shared Go-oracle corpus.
//
// Mirrors the sdk/python sibling test_purchase_refusal_parity.py; the Go emitter is
// sdk/go/connect/gen_purchase_refusal_vectors_test.go.
//
// Every row is a local refusal of a purchase verb: one fault, which pins the refusal's
// token, or two, which pins which check runs first. Each row is driven through the
// public execute of the client or the Broker client and must be refused before anything
// is sent, with the row's failure class, its reason token and the item it names.
import { describe, expect, it } from "vitest";
import vectorsFile from "../../go/connect/testdata/purchase-refusal-vectors.json";
import { createBrokerClient, createClient, ForaCallError, type UnarySend } from "../client/index.ts";
import { createVerifier, type VerifiedOffer } from "../core/verifier.ts";
import { RefusalError } from "../src/refusal.ts";
import { cases, expectedOutcome, outcomeOf, ownResultApplies } from "./corpus-harness.ts";
import { genSigner, recordingSend } from "./wba-fixtures.ts";

type PurchaseRefusalVector = {
	name: string;
	verb: string;
	requester: { id: string; domain: string } | null;
	signer: boolean;
	signature_agent: string;
	offers: Array<{ offer_id: string; exchange: string; signature: string } | null>;
	kind: string;
	item: number | null;
	outcome: string;
};
const vectors = (vectorsFile as { vectors: PurchaseRefusalVector[] }).vectors;

/** The item a refusal's message names, as the Go emitter reads it; null when none. */
function itemNamed(message: string): number | null {
	const m = /\bitem (\d+)\b/.exec(message);
	return m === null ? null : Number(m[1]);
}

/** Mint each item through the public escape: a verifier in mode "off" mints whatever it is
 * handed, and a null item is minted from no offer. */
async function verifiedOffers(row: PurchaseRefusalVector): Promise<VerifiedOffer[]> {
	const off = createVerifier("off", { resolve: async () => undefined, now: () => 0 });
	return (await off.sort(row.offers)).verified;
}

async function call(row: PurchaseRefusalVector, send: UnarySend): Promise<unknown> {
	const { privKey, keyid } = await genSigner();
	const options = {
		...(row.requester === null ? {} : { requester: { ...row.requester, type: "REQUESTER_TYPE_AGENT" } }),
		...(row.signer ? { signer: { privKey, keyid } } : {}),
		...(row.signature_agent === "" ? {} : { signatureAgent: row.signature_agent }),
		send,
	};
	const offers = await verifiedOffers(row);
	switch (row.verb) {
		case "execute":
			return createClient("https://exchange.test", options).execute(offers[0] as VerifiedOffer);
		case "execute_batch":
			return createClient("https://exchange.test", options).execute(offers);
		case "broker_execute":
			return createBrokerClient("https://broker.test", options).execute(offers);
		default:
			throw new Error(`unknown verb ${row.verb}`);
	}
}

describe("purchase-refusal corpus", () => {
	for (const { pointer, row } of cases("purchase-refusal", vectors)) {
		it(pointer, async () => {
			const { send, seen } = recordingSend({});

			const err = await call(row, send).then(
				() => undefined,
				(e: unknown) => e,
			);

			expect(seen, "a server was contacted; the refusal must be local").toEqual([]);
			expect(err).toBeInstanceOf(ForaCallError);
			const failure = err as ForaCallError;
			expect(failure.cause).toBeInstanceOf(RefusalError);
			const refusal = failure.cause as RefusalError;
			expect(outcomeOf(false, refusal.reason)).toBe(expectedOutcome(pointer, row.outcome));
			if (ownResultApplies(pointer)) {
				expect(failure.kind).toBe(row.kind);
				expect(itemNamed(refusal.message)).toBe(row.item);
			}
		});
	}
});
