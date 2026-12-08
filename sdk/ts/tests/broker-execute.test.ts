// BrokerClient.execute and the batch form of Client.execute (TypeScript side) — mirror
// of sdk/go/connect/broker_execute_test.go.
//
// Driven against peers on the peer network: what is under test is the request the client
// builds and signs, and how it decodes the Broker's combined answer. The refusals the
// clients make before sending are replayed from the purchase-refusal corpus
// (purchase-refusal.parity.test.ts).
import { describe } from "vitest";
import { verifyOfferAcceptance, verifyRequestAcceptance } from "../src/acceptance.ts";
import type { RefusalError } from "../src/refusal.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { callError } from "./harness/client.ts";
import { expect, type Fixtures, test } from "./harness/test.ts";

/** The Broker's combined answer to a batch over Exchanges `a` and `b`. */
function combined(a: string, b: string) {
	return {
		ver: ProtocolVersion,
		items: [
			{ offer_id: "offer-a1", transaction_id: "tx-a1", cost: { amount: "1.25", currency: "USD" } },
			{
				offer_id: "offer-b1",
				refusal: {
					party: b,
					code: "permission_denied",
					detail: {
						domain: "fora.v1.ExchangeService",
						message: "no account",
						transaction_denial: { reason: "DENIAL_REASON_ACCOUNT_NOT_REGISTERED" },
					},
				},
			},
			{ offer_id: "offer-a2", transaction_id: "tx-a2", cost: { amount: "1.25", currency: "EUR" } },
		],
		exchanges: [
			{ exchange: a, offer_ids: ["offer-a1", "offer-a2"], agent_identity_hash: "thumb" },
			{ exchange: b, offer_ids: ["offer-b1"] },
		],
		totals: [
			{ amount: "1.25", currency: "USD" },
			{ amount: "1.25", currency: "EUR" },
		],
	};
}

/** The body's items carry the offers, each with an acceptance that verifies, and one request
 * acceptance covers the complete ordered set. */
async function expectAcceptances(
	body: Record<string, unknown>,
	offers: Record<string, unknown>[],
	agent: Fixtures["agent"],
): Promise<void> {
	const items = body.items as Array<Record<string, unknown>>;
	expect(items.map((item) => item.offer)).toEqual(offers);
	for (const [i, item] of items.entries()) {
		const acceptance = item.agent_acceptance as Record<string, string>;
		await expect(
			verifyOfferAcceptance(
				{
					offerSig: offers[i]?.signature as string,
					requesterId: agent.requester.id,
					requesterDomain: agent.requester.domain,
					idempotencyKey: "relay-key",
				},
				acceptance.signature as string,
				agent.keys.public,
			),
		).resolves.toBe(true);
	}
	// One request acceptance over the complete ordered set: each Exchange the Broker
	// relays to derives its own projection from it.
	const requestAcceptance = body.agent_request_acceptance as Record<string, unknown>;
	const signedItems = offers.map((o) => ({
		offerSig: o.signature as string,
		exchange: o.exchange as string,
	}));
	await expect(
		verifyRequestAcceptance(
			{
				items: signedItems,
				requesterId: agent.requester.id,
				requesterDomain: agent.requester.domain,
				idempotencyKey: "relay-key",
			},
			requestAcceptance.signature as string,
			agent.keys.public,
		),
	).resolves.toBe(true);
}

/** The two Exchanges a Broker relays to, the Broker, and the offers the relay carries: two of
 * the first Exchange and one of the second. */
async function relayCast(peers: Fixtures["peers"]) {
	const exchangeA = await peers("exchange-a");
	const exchangeB = await peers("exchange-b");
	return {
		exchangeA,
		exchangeB,
		brokerPeer: await peers("broker"),
		a1: await exchangeA.offer("offer-a1"),
		b1: await exchangeB.offer("offer-b1"),
		a2: await exchangeA.offer("offer-a2"),
	};
}

describe("BrokerClient.execute", () => {
	test("relays a mixed batch as one signed request and decodes the combined answer", async ({
		peers,
		agent,
		client,
	}) => {
		const { exchangeA, exchangeB, brokerPeer, a1, b1, a2 } = await relayCast(peers);
		brokerPeer.answer(Answer.json(combined(exchangeA.host, exchangeB.host)));
		const broker = client(brokerPeer, { role: "broker" });

		const resp = await broker.execute([a1.verified, b1.verified, a2.verified], {
			idempotencyKey: "relay-key",
		});

		expect(brokerPeer.only().path).toBe("/fora.v1.BrokerService/ExecuteTransaction");
		const body = brokerPeer.only().json();
		expect(body.ver).toBe("1.0");
		expect(body.idempotency_key).toBe("relay-key");
		expect(body.requester).toEqual(agent.requester);
		const offers = [a1.offer, b1.offer, a2.offer];
		await expectAcceptances(body, offers, agent);

		// The refused group rides in the body, the other Exchange's results unchanged. The
		// refusing party is the Exchange the refused item's offer names.
		expect(resp.items?.[1]?.refusal?.party).toBe(exchangeB.host);
		expect(resp.items?.[1]?.refusal?.code).toBe("permission_denied");
		expect(resp.items?.[1]?.refusal?.detail?.transaction_denial?.reason).toBe("DENIAL_REASON_ACCOUNT_NOT_REGISTERED");
		expect(resp.items?.[0]?.transaction_id).toBe("tx-a1");
		expect(resp.items?.[2]?.refusal).toBeUndefined();
		// Per-currency totals, never summed across currencies.
		expect(resp.totals?.map((t) => t.currency)).toEqual(["USD", "EUR"]);
		expect(resp.exchanges?.[0]?.offer_ids).toEqual(["offer-a1", "offer-a2"]);
	});

	test("sends a single offer as the degenerate one-item purchase", async ({ peers, client }) => {
		const exchangeA = await peers("exchange-a");
		const brokerPeer = (await peers("broker")).answer(Answer.json({ ver: ProtocolVersion }));
		const one = await exchangeA.offer("offer-one");

		await client(brokerPeer, { role: "broker" }).execute([one.verified]);

		const body = brokerPeer.only().json();
		expect((body.items as unknown[]).length).toBe(1);
		expect(body.agent_request_acceptance).toBeDefined();
		expect(body.idempotency_key).toBeTypeOf("string");
	});

	test("treats an explicit :443 and a different case as the same signing directory", async ({
		peers,
		agent,
		client,
	}) => {
		const brokerPeer = (await peers("broker")).answer(Answer.json({ ver: ProtocolVersion }));
		const one = await (await peers("exchange-a")).offer("offer-one");
		const broker = client(brokerPeer, {
			role: "broker",
			requester: { ...agent.requester, domain: `${agent.requester.domain.toUpperCase()}:443` },
		});
		await broker.execute([one.verified]);
		expect(brokerPeer.requests.length).toBe(1);
	});
});

describe("BrokerClient.execute, refused answers", () => {
	test("refuses an answer that names the refusing party under the pre-rename exchange field", async ({
		peers,
		client,
	}) => {
		const { exchangeA, exchangeB, brokerPeer, a1, b1, a2 } = await relayCast(peers);
		const answer = combined(exchangeA.host, exchangeB.host);
		const items = answer.items.map((it) =>
			"refusal" in it && it.refusal !== undefined
				? { ...it, refusal: { exchange: it.refusal.party, code: it.refusal.code, detail: it.refusal.detail } }
				: it,
		);
		brokerPeer.answer(Answer.json({ ...answer, items }));

		const err = await callError(
			client(brokerPeer, { role: "broker" }).execute([a1.verified, b1.verified, a2.verified], {
				idempotencyKey: "relay-key",
			}),
		);

		expect(err.kind).toBe("malformed");
	});

	test("surfaces the Broker's own refusal as a typed failure", async ({ peers, client }) => {
		const brokerPeer = await peers("broker");
		const one = await (await peers("exchange-a")).offer("offer-one");
		brokerPeer.answer(
			Answer.unauthenticated("requester mismatch", {
				details: [
					{
						type: "fora.v1.ErrorDetail",
						value: "ChJyZXF1ZXN0ZXIgbWlzbWF0Y2gSFWZvcmEudjEuQnJva2VyU2VydmljZYoBAggC",
						debug: {
							domain: "fora.v1.BrokerService",
							message: "requester mismatch",
							requestAuthFailure: { reason: "REQUEST_AUTH_FAILURE_REASON_SIGNATURE_INVALID" },
						},
					},
				],
			}),
		);

		const err = await callError(client(brokerPeer, { role: "broker" }).execute([one.verified]));

		expect(err.kind).toBe("refused");
		expect(err.detail?.request_auth_failure?.reason).toBe("REQUEST_AUTH_FAILURE_REASON_SIGNATURE_INVALID");
	});
});

describe("BrokerClient.execute with a Signature-Agent that carries credentials", () => {
	test.for([
		"https",
		"http",
	])("refuses a %s Signature-Agent that carries credentials without naming them", async (scheme, { peers, client }) => {
		const brokerPeer = (await peers("broker")).answer(Answer.json({}));
		const one = await (await peers("exchange-a")).offer("offer-one");
		const broker = client(brokerPeer, { role: "broker", signatureAgent: `${scheme}://user:pw@agent.test` });
		const err = await callError(broker.execute([one.verified]));
		const chain: string[] = [];
		for (let e: unknown = err; e instanceof Error; e = e.cause) chain.push(e.message);
		expect(chain.join("\n")).not.toContain("pw");
		expect((err.cause as RefusalError).reason).toBe("signature_agent_not_origin");
		expect(brokerPeer.requests).toEqual([]);
	});
});

describe("Client.execute with several offers", () => {
	test("buys several offers from one Exchange in one request", async ({ exchange, agent, client }) => {
		exchange.answer(Answer.json({ ver: ProtocolVersion }));
		const first = await exchange.offer("offer-1");
		const second = await exchange.offer("offer-2");

		await client(exchange).execute([first.verified, second.verified], { idempotencyKey: "batch-key" });

		expect(exchange.only().path).toBe("/fora.v1.ExchangeService/ExecuteTransaction");
		const body = exchange.only().json();
		expect((body.items as unknown[]).length).toBe(2);
		const requestAcceptance = body.agent_request_acceptance as Record<string, unknown>;
		await expect(
			verifyRequestAcceptance(
				{
					items: [first.offer, second.offer].map((o) => ({
						offerSig: o.signature as string,
						exchange: exchange.host,
					})),
					requesterId: agent.requester.id,
					requesterDomain: agent.requester.domain,
					idempotencyKey: "batch-key",
				},
				requestAcceptance.signature as string,
				agent.keys.public,
			),
		).resolves.toBe(true);
	});
});
