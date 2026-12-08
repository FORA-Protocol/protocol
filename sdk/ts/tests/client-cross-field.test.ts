// The client holds what it sends and what it reads to the contract's cross-field rules.
//
// The rules of the proto that no per-field schema expresses (a catalog term states its price, an
// offer's term states none, a reporting obligation needs a reporting block) are the Go client's
// validator's to enforce, on the message and on every message nested in it, and there is no way to
// turn it off. This is the TypeScript client's counterpart, on the request before it is signed and on
// the answer before a verb reads it, and the refusal is `malformed` with the rule's id in its message.
// The strict check (`strict: true`) is the further check that refuses a field the contract does not
// describe; the cross-field rules hold without it.

import { describe } from "vitest";
import { Answer } from "./harness/answers.ts";
import { callError, samplePush } from "./harness/client.ts";
import { discoveryClient } from "./harness/discovery.ts";
import { expect, test } from "./harness/test.ts";

/** A push whose one entry has a term with no price: ResourceEntry.terms.pricing_required. */
function unpricedPush(): Record<string, unknown> {
	const push = samplePush();
	const [entry] = push.entries as [{ terms: [Record<string, unknown>] }];
	delete entry.terms[0].pricing;
	return push;
}

describe("a request that breaks a cross-field rule", () => {
	test("is refused before it is signed, with the rule's id, and nothing is sent", async ({ peer, client }) => {
		const catalog = client(peer, { role: "catalog" });
		const err = await callError(catalog.pushResources(unpricedPush()));

		expect(err.kind).toBe("malformed");
		expect(String(err.cause)).toContain("resource_entry.terms.pricing_required");
		expect(String(err.cause)).toContain("/entries/0");
		expect(peer.requests, "a request that breaks a rule was sent").toEqual([]);
	});

	test("is sent once the rule holds: the control", async ({ peer, client }) => {
		peer.answer(Answer.json({ ver: "1.0" }));
		await client(peer, { role: "catalog" }).pushResources(samplePush());
		expect(peer.requests.length).toBe(1);
	});
});

describe("an answer that breaks a cross-field rule", () => {
	/** A discovery answer with one offer whose term states a price, which an offer's term never does:
	 * Offer.terms.pricing_unset, on a message nested two levels down. */
	const answerWith = (priced: boolean) => ({
		offer_groups: [
			{
				uri: "https://publisher.test/a",
				offers: [
					{
						offer_id: "o-1",
						exchange: "exchange.test",
						terms: [
							{
								semantics: "TERM_SEMANTICS_ENUMERATED",
								...(priced ? { pricing: { model: "PRICING_MODEL_FREE", rate: "0" } } : {}),
							},
						],
					},
				],
			},
		],
	});

	test("is refused as malformed, with the rule's id, though the strict check is off", async ({ peer, client }) => {
		const err = await callError(discoveryClient({ peer, client }, answerWith(true)).discover({ exchange: peer.host }));

		expect(err.kind).toBe("malformed");
		expect(String(err.cause)).toContain("offer.terms.pricing_unset");
	});

	test("is read once the rule holds: the control", async ({ peer, client }) => {
		const found = await discoveryClient({ peer, client }, answerWith(false)).discover({ exchange: peer.host });
		expect(found.groups).toHaveLength(1);
	});
});
