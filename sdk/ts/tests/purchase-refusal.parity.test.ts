// Purchase-refusal parity (TypeScript side): replay of the shared Go-oracle corpus.
//
// Mirrors the sdk/python sibling test_purchase_refusal_parity.py; the Go emitter is
// sdk/go/connect/gen_purchase_refusal_vectors_test.go.
//
// Every row is one local refusal of a purchase verb, with a single fault: a missing or
// unnamed requester, no signer, no offers, an item that carries no offer, an unsigned
// offer, offers from two Exchanges on a direct purchase, an offer that names no Exchange
// or a requester that is not the signer on a relayed one. Each row is driven through the
// public execute of the client or the Broker client and must be refused before anything
// is sent, with the row's failure class and the row's reason token.
import { describe, expect, it } from "vitest";
import vectorsFile from "../../go/connect/testdata/purchase-refusal-vectors.json";
import { createBrokerClient, createClient, ForaCallError, type UnaryRequest, type UnarySend } from "../client/index.ts";
import { createVerifier, type VerifiedOffer } from "../core/verifier.ts";
import { RefusalError } from "../src/refusal.ts";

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

/** Mint each item through the public escape: a verifier in mode "off" mints whatever it is
 * handed, and a null item is minted from no offer. */
async function verifiedOffers(row: PurchaseRefusalVector): Promise<VerifiedOffer[]> {
	const off = createVerifier("off", { resolve: async () => undefined, now: () => 0 });
	return (await off.sort(row.offers)).verified;
}

async function call(row: PurchaseRefusalVector, send: UnarySend): Promise<unknown> {
	const keys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
	const options = {
		...(row.requester === null ? {} : { requester: { ...row.requester, type: "REQUESTER_TYPE_AGENT" } }),
		...(row.signer ? { signer: { privKey: keys.privateKey, keyid: "agent.v1" } } : {}),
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
	for (const row of vectors) {
		it(`purchase-refusal#${row.name}`, async () => {
			const seen: UnaryRequest[] = [];
			const send: UnarySend = async (req) => {
				seen.push(req);
				return { status: 200, body: "{}" };
			};

			const err = await call(row, send).then(
				() => undefined,
				(e: unknown) => e,
			);

			expect(seen, "a server was contacted; the refusal must be local").toEqual([]);
			expect(err).toBeInstanceOf(ForaCallError);
			const failure = err as ForaCallError;
			expect(failure.kind).toBe(row.kind);
			expect(failure.cause).toBeInstanceOf(RefusalError);
			const refusal = failure.cause as RefusalError;
			expect(`refused:${refusal.reason}`).toBe(row.outcome);
			if (row.item !== null) {
				expect(refusal.message).toContain(`item ${row.item}`);
			}
		});
	}
});
