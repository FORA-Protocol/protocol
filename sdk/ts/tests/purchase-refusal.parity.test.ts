// Purchase-refusal parity (TypeScript side): replay of the shared Go-oracle corpus.
//
// Mirrors the sdk/python sibling test_purchase_refusal_parity.py; the Go emitter is
// sdk/go/connect/gen_purchase_refusal_vectors_test.go.
//
// Every row is a local refusal of a purchase verb with one fault (one row has two, to pin
// a dependency). Each row is driven through the public execute of the client or the
// Broker client and must be refused before anything is sent, with the row's reason
// token, failure class and the item it names.
import { describe } from "vitest";
import vectorsFile from "../../go/connect/testdata/purchase-refusal-vectors.json";
import { ForaCallError } from "../client/index.ts";
import type { VerifiedOffer } from "../core/verifier.ts";
import { RefusalError } from "../src/refusal.ts";
import { offVerifier, rejection } from "./harness/client.ts";
import { cases, expectedOutcome, outcomeOf, ownResultApplies } from "./harness/corpus.ts";
import { expect, type Fixtures, test } from "./harness/test.ts";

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

/** What the call ended in: accepted, or refused with the token its RefusalError carries
 * ("refused:" when it carries none). */
function outcomeOfCall(err: unknown): string {
	if (err === undefined) return outcomeOf(true);
	const cause = err instanceof ForaCallError ? err.cause : undefined;
	return outcomeOf(false, cause instanceof RefusalError ? cause.reason : undefined);
}

/** The call a row states, through the public execute of the client or the Broker client of `peer`.
 * The agent's own identity is the default; the row's requester and Signature-Agent replace it,
 * and a row with no signer configures none. */
async function call(row: PurchaseRefusalVector, { agent, client, peer }: Pick<Fixtures, "agent" | "client" | "peer">) {
	const options = {
		requester: row.requester === null ? undefined : { ...agent.requester, ...row.requester },
		signer: row.signer ? agent.signer : undefined,
		signatureAgent: row.signature_agent === "" ? undefined : row.signature_agent,
	};
	// Verification off mints whatever it is handed; a null item is minted from no offer.
	const offers: VerifiedOffer[] = (await offVerifier().sort(row.offers)).verified;
	switch (row.verb) {
		case "execute":
			return client(peer, options).execute(offers[0] as VerifiedOffer);
		case "execute_batch":
			return client(peer, options).execute(offers);
		case "broker_execute":
			return client(peer, { ...options, role: "broker" }).execute(offers);
		default:
			throw new Error(`unknown verb ${row.verb}`);
	}
}

describe("purchase-refusal corpus", () => {
	for (const { pointer, row } of cases("purchase-refusal", vectors)) {
		test(pointer, async ({ agent, client, peer }) => {
			const err = await rejection(call(row, { agent, client, peer }));

			expect(outcomeOfCall(err)).toBe(expectedOutcome(pointer, row.outcome));
			if (ownResultApplies(pointer)) {
				expect(peer.requests, "a server was contacted; the refusal must be local").toEqual([]);
				const failure = err as ForaCallError;
				expect(failure.kind).toBe(row.kind);
				expect(itemNamed((failure.cause as RefusalError).message)).toBe(row.item);
				if (row.outcome === "refused:signature_agent_not_origin") {
					expect((failure.cause as RefusalError).cause, "the refusal lost the parse error behind it").toBeDefined();
				}
			}
		});
	}
});
