// BrokerClient.execute and the batch form of Client.execute (TypeScript side) — mirror
// of sdk/go/connect/broker_execute_test.go.
//
// Driven through an INJECTED send, like the rest of this client's verb tests: what is
// under test is the request the client builds and signs, the refusals it makes before
// sending, and how it decodes the Broker's combined answer — not undici.
import { describe, expect, it } from "vitest";

import { createBrokerClient, type UnaryRequest } from "../client/index.ts";
import { verifyOfferAcceptance, verifyRequestAcceptance } from "../src/acceptance.ts";
import type { RefusalError } from "../src/refusal.ts";
import { ProtocolVersion } from "../src/wire.ts";
import {
	BROKER_URL,
	bodyOf,
	callError,
	EXCHANGE_A,
	EXCHANGE_B,
	EXCHANGE_HOST,
	EXCHANGE_URL,
	offerAt,
	REQUESTER,
	signingClient,
	signingFace,
} from "./harness/client.ts";
import { unauthenticated } from "./harness/signed-peer.ts";

const COMBINED = {
	ver: ProtocolVersion,
	items: [
		{ offer_id: "offer-a1", transaction_id: "tx-a1", cost: { amount: "1.25", currency: "USD" } },
		{
			offer_id: "offer-b1",
			refusal: {
				party: EXCHANGE_B,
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
		{ exchange: EXCHANGE_A, offer_ids: ["offer-a1", "offer-a2"], agent_identity_hash: "thumb" },
		{ exchange: EXCHANGE_B, offer_ids: ["offer-b1"] },
	],
	totals: [
		{ amount: "1.25", currency: "USD" },
		{ amount: "1.25", currency: "EUR" },
	],
};

describe("BrokerClient.execute", () => {
	it("relays a mixed batch as one signed request and decodes the combined answer", async () => {
		const a1 = await offerAt("offer-a1", EXCHANGE_A);
		const b1 = await offerAt("offer-b1", EXCHANGE_B);
		const a2 = await offerAt("offer-a2", EXCHANGE_A);
		const { agent, client: broker, seen } = await signingFace(createBrokerClient, BROKER_URL, COMBINED);

		const resp = await broker.execute([a1.verified, b1.verified, a2.verified], {
			idempotencyKey: "relay-key",
		});

		expect(seen[0]?.url).toBe(`${BROKER_URL}/fora.v1.BrokerService/ExecuteTransaction`);
		const body = bodyOf(seen[0] as UnaryRequest);
		expect(body.ver).toBe("1.0");
		expect(body.idempotency_key).toBe("relay-key");
		expect(body.requester).toEqual(REQUESTER);
		const items = body.items as Array<Record<string, unknown>>;
		const offers = [a1.offer, b1.offer, a2.offer];
		expect(items.map((item) => item.offer)).toEqual(offers);
		for (const [i, item] of items.entries()) {
			const acceptance = item.agent_acceptance as Record<string, string>;
			await expect(
				verifyOfferAcceptance(
					{
						offerSig: offers[i]?.signature as string,
						requesterId: REQUESTER.id,
						requesterDomain: REQUESTER.domain,
						idempotencyKey: "relay-key",
					},
					acceptance.signature as string,
					agent.keyPair.publicKey,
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
					requesterId: REQUESTER.id,
					requesterDomain: REQUESTER.domain,
					idempotencyKey: "relay-key",
				},
				requestAcceptance.signature as string,
				agent.keyPair.publicKey,
			),
		).resolves.toBe(true);

		// The refused group rides in the body, the other Exchange's results unchanged. The
		// refusing party is the Exchange the refused item's offer names.
		expect(resp.items?.[1]?.refusal?.party).toBe(EXCHANGE_B);
		expect(resp.items?.[1]?.refusal?.code).toBe("permission_denied");
		expect(resp.items?.[1]?.refusal?.detail?.transaction_denial?.reason).toBe("DENIAL_REASON_ACCOUNT_NOT_REGISTERED");
		expect(resp.items?.[0]?.transaction_id).toBe("tx-a1");
		expect(resp.items?.[2]?.refusal).toBeUndefined();
		// Per-currency totals, never summed across currencies.
		expect(resp.totals?.map((t) => t.currency)).toEqual(["USD", "EUR"]);
		expect(resp.exchanges?.[0]?.offer_ids).toEqual(["offer-a1", "offer-a2"]);
	});

	it("sends a single offer as the degenerate one-item purchase", async () => {
		const one = await offerAt("offer-one", EXCHANGE_A);
		const { client: broker, seen } = await signingFace(createBrokerClient, BROKER_URL, { ver: ProtocolVersion });

		await broker.execute([one.verified]);

		const body = bodyOf(seen[0] as UnaryRequest);
		expect((body.items as unknown[]).length).toBe(1);
		expect(body.agent_request_acceptance).toBeDefined();
		expect(body.idempotency_key).toBeTypeOf("string");
	});

	it("treats an explicit :443 and a different case as the same signing directory", async () => {
		const one = await offerAt("offer-one", EXCHANGE_A);
		const { client: broker, seen } = await signingFace(createBrokerClient, BROKER_URL, { ver: ProtocolVersion }, 200, {
			requester: { ...REQUESTER, domain: `${REQUESTER.domain.toUpperCase()}:443` },
		});
		await broker.execute([one.verified]);
		expect(seen.length).toBe(1);
	});

	it("refuses an answer that names the refusing party under the pre-rename exchange field", async () => {
		const a1 = await offerAt("offer-a1", EXCHANGE_A);
		const b1 = await offerAt("offer-b1", EXCHANGE_B);
		const a2 = await offerAt("offer-a2", EXCHANGE_A);
		const items = COMBINED.items.map((it) =>
			"refusal" in it && it.refusal !== undefined
				? { ...it, refusal: { exchange: it.refusal.party, code: it.refusal.code, detail: it.refusal.detail } }
				: it,
		);
		const { client: broker } = await signingFace(createBrokerClient, BROKER_URL, { ...COMBINED, items });

		const err = await callError(
			broker.execute([a1.verified, b1.verified, a2.verified], { idempotencyKey: "relay-key" }),
		);

		expect(err.kind).toBe("malformed");
	});

	it("surfaces the Broker's own refusal as a typed failure", async () => {
		const one = await offerAt("offer-one", EXCHANGE_A);
		const { client: broker } = await signingFace(
			createBrokerClient,
			BROKER_URL,
			unauthenticated("requester mismatch", {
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
			401,
		);

		const err = await callError(broker.execute([one.verified]));

		expect(err.kind).toBe("refused");
		expect(err.detail?.request_auth_failure?.reason).toBe("REQUEST_AUTH_FAILURE_REASON_SIGNATURE_INVALID");
	});
});

describe("BrokerClient.execute with a Signature-Agent that carries credentials", () => {
	it.each([
		"https",
		"http",
	])("refuses a %s Signature-Agent that carries credentials without naming them", async (scheme) => {
		const one = await offerAt("offer-one", EXCHANGE_A);
		const { client: broker, seen } = await signingFace(createBrokerClient, BROKER_URL, {}, 200, {
			signatureAgent: `${scheme}://user:pw@agent.test`,
		});
		const err = await callError(broker.execute([one.verified]));
		const chain: string[] = [];
		for (let e: unknown = err; e instanceof Error; e = e.cause) chain.push(e.message);
		expect(chain.join("\n")).not.toContain("pw");
		expect((err.cause as RefusalError).reason).toBe("signature_agent_not_origin");
		expect(seen.length).toBe(0);
	});
});

describe("Client.execute with several offers", () => {
	it("buys several offers from one Exchange in one request", async () => {
		const first = await offerAt("offer-1", EXCHANGE_HOST);
		const second = await offerAt("offer-2", EXCHANGE_HOST);
		const { agent, client, seen } = await signingClient({ ver: ProtocolVersion });

		await client.execute([first.verified, second.verified], { idempotencyKey: "batch-key" });

		expect(seen[0]?.url).toBe(`${EXCHANGE_URL}/fora.v1.ExchangeService/ExecuteTransaction`);
		const body = bodyOf(seen[0] as UnaryRequest);
		expect((body.items as unknown[]).length).toBe(2);
		const requestAcceptance = body.agent_request_acceptance as Record<string, unknown>;
		await expect(
			verifyRequestAcceptance(
				{
					items: [first.offer, second.offer].map((o) => ({
						offerSig: o.signature as string,
						exchange: EXCHANGE_HOST,
					})),
					requesterId: REQUESTER.id,
					requesterDomain: REQUESTER.domain,
					idempotencyKey: "batch-key",
				},
				requestAcceptance.signature as string,
				agent.keyPair.publicKey,
			),
		).resolves.toBe(true);
	});
});
