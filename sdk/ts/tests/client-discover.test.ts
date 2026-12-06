// The FORA client's discovery verb and how it reads an answer (TypeScript side) — mirror of the sdk/go connect suite.
//
// Driven against a peer on the peer network, as client.test.ts is.

import { describe } from "vitest";
import { NOT_CANONICAL_WIRE_NAMING } from "../client/index.ts";
import { clientAnswering, discoverFails } from "./harness/clients.ts";
import { discoveryClient, offerDiscovery } from "./harness/discovery.ts";
import { verbMembers } from "./harness/exchange.ts";
import { expect, test } from "./harness/test.ts";

describe("discover", () => {
	test("addresses the Connect unary path and stamps the envelope it owns", async ({ peer, agent, client }) => {
		const c = clientAnswering({ peer, client }, verbMembers(peer.host), 200, { base: `${peer.url}/` });

		await c.discover({ exchange: peer.host, uris: ["https://site.test/a"] });

		const seen = peer.only();
		expect(seen.path).toBe("/fora.v1.ExchangeService/DiscoverResources");
		expect(seen.header("content-type")).toBe("application/json");
		expect(seen.header("connect-protocol-version")).toBe("1");
		const body = seen.json();
		expect(body.ver).toBe("1.0");
		expect(body.requester).toEqual(agent.requester);
		// The recipient is the caller's to state. A value the transport filled in from
		// the address it was already dialling would restate the dial target, not check it.
		expect(body.exchange).toBe(peer.host);
	});

	test("leaves a value the caller set alone, and does not mutate the caller's message", async ({ peer, client }) => {
		const c = clientAnswering({ peer, client }, verbMembers(peer.host));
		const mine = { id: "someone-else", domain: "other.test", type: "REQUESTER_TYPE_AGENT" };
		const query: Record<string, unknown> = { ver: "9.9", exchange: peer.host, requester: mine };

		await c.discover(query);

		const body = peer.only().json();
		expect(body.ver).toBe("9.9");
		expect(body.requester).toEqual(mine);
		expect(query).toEqual({ ver: "9.9", exchange: peer.host, requester: mine });
	});

	// The rate-limit standing had NO test in this language, which is how the two ports
	// drifted apart on it unnoticed. Every member but one is what the schema decoded — the
	// same two normalizations Go's decode performs, so all three agree — and reset_at is
	// the exception, because it is the one the Python parse cannot return unchanged and so
	// the one both ports take from the wire.
	test("reports the decoded rate limit, and the peer's own spelling of reset_at", async ({ peer, client }) => {
		const rateLimit = {
			// proto3 JSON lets an int32 travel as a string, so this needs no hostile peer.
			limit: "300",
			remaining: 299,
			reset_at: "2099-01-01T00:00:00.123Z",
			vendor_extra: "x",
		};
		const c = clientAnswering({ peer, client }, verbMembers(peer.host, { rate_limit: rateLimit }));

		const result = await c.discover({ exchange: peer.host });

		expect(result.rateLimit).toBeDefined();
		expect(result.rateLimit?.limit, "a string-spelled int32 reached the caller").toBe(300);
		expect(result.rateLimit?.remaining).toBe(299);
		expect(result.rateLimit, "an undeclared member reached the caller").not.toHaveProperty("vendor_extra");
		// Not ".123000Z", and not re-rendered to any other equivalent spelling.
		expect(result.rateLimit?.reset_at).toBe("2099-01-01T00:00:00.123Z");
	});
});

describe("discover: groups and attribution", () => {
	test("reports no rate limit when the responder sent none", async ({ peer, client }) => {
		const c = clientAnswering({ peer, client }, verbMembers(peer.host));

		expect((await c.discover({ exchange: peer.host })).rateLimit).toBeUndefined();
	});

	test("keeps every requested URI's group and its typed reason", async ({ exchange, client }) => {
		const c = await offerDiscovery({ exchange, client }, (offer) => ({
			offer_groups: [
				{ uri: "https://site.test/a", offers: [offer] },
				{
					uri: "https://site.test/b",
					absence_reason: "OFFER_ABSENCE_REASON_TEMPORARILY_UNAVAILABLE",
				},
			],
		}));

		const result = await c.discover({ exchange: exchange.host });

		expect(result.groups).toHaveLength(2);
		expect(result.groups[0]?.result.verified).toHaveLength(1);
		expect(result.groups[1]?.absenceReason).toBe("OFFER_ABSENCE_REASON_TEMPORARILY_UNAVAILABLE");
		expect(result.exchange).toBe(exchange.host);
	});

	test("reads the grouped and flat lists as alternatives, never both", async ({ exchange, client }) => {
		const c = await offerDiscovery({ exchange, client }, (offer) => ({
			offer_groups: [{ uri: "https://site.test/a", offers: [offer] }],
			offers: [offer], // the same offer, mirrored
		}));

		const result = await c.discover({ exchange: exchange.host });

		expect(result.groups).toHaveLength(1);
		expect(result.groups[0]?.result.verified).toHaveLength(1);
	});

	test("attributes a flat-only answer only when the query named exactly one URI", async ({ exchange, client }) => {
		const { offer, publicKey } = await exchange.offer();
		const c = discoveryClient({ peer: exchange, client }, { offers: [offer] }, publicKey);

		const single = await c.discover({ exchange: exchange.host, uris: ["https://site.test/a"] });
		expect(single.groups[0]?.uri).toBe("https://site.test/a");

		const multi = await c.discover({
			exchange: exchange.host,
			uris: ["https://site.test/a", "https://site.test/b"],
		});
		// The SDK does not invent an attribution the wire never made.
		expect(multi.groups[0]?.uri).toBe("");
	});
});

describe("discover: verification", () => {
	test("verifies fail-closed: an offer whose key does not resolve is rejected, not dropped", async ({
		exchange,
		client,
	}) => {
		const { offer } = await exchange.offer();
		const c = discoveryClient(
			{ peer: exchange, client },
			{ offer_groups: [{ uri: "https://site.test/a", offers: [offer] }] },
		);

		const result = await c.discover({ exchange: exchange.host });

		expect(result.groups[0]?.result.verified).toEqual([]);
		expect(result.groups[0]?.result.rejected).toHaveLength(1);
	});
});

describe("reading an answer", () => {
	test("refuses a lowerCamelCase body rather than parsing away every multiword field", async ({ peer, client }) => {
		// What a stock connect-go server serves: no snake_case codec registered. The
		// generated schema would strip offerGroups and answer an empty, successful result.
		const err = await discoverFails(
			{ peer, client },
			{ ...verbMembers(peer.host), offerGroups: [{ uri: "https://site.test/a", offers: [] }] },
		);

		expect(err.kind).toBe("malformed");
		expect(err.reasonOf()).toBe(NOT_CANONICAL_WIRE_NAMING);
	});

	test("turns a Connect error envelope into the typed failure, reason included", async ({ peer, client }) => {
		const err = await discoverFails(
			{ peer, client },
			{
				code: "permission_denied",
				message: "balance too low",
				details: [
					{
						type: "fora.v1.ErrorDetail",
						value: "Cg9iYWxhbmNlIHRvbyBsb3cSF2ZvcmEudjEuRXhjaGFuZ2VTZXJ2aWNlUgIIAg",
						debug: {
							domain: "fora.v1.ExchangeService",
							message: "balance too low",
							transactionDenial: { reason: "DENIAL_REASON_INSUFFICIENT_BALANCE" },
						},
					},
				],
			},
			403,
		);

		expect(err.kind).toBe("refused");
		expect(err.status).toBe(403);
		expect(err.reasonOf()).toBe("permission_denied");
		expect(err.detail?.transaction_denial?.reason).toBe("DENIAL_REASON_INSUFFICIENT_BALANCE");
	});

	test("classifies a peer that never reached a verdict as unreachable", async ({ peer, client }) => {
		const err = await discoverFails({ peer, client }, { code: "unavailable", message: "draining" }, 503);

		expect(err.kind).toBe("unreachable");
	});

	test("reports a redirect as an answer rather than taking the hop", async ({ peer, client }) => {
		const err = await discoverFails({ peer, client }, { code: "unknown" }, 302);

		// Unreachable, not refused: this client did not follow the hop, so the call never
		// reached a server that could decline it — and a redirect body carries nothing to
		// read as a verdict, even when it happens to look like a Connect envelope.
		expect(err.kind).toBe("unreachable");
		expect(err.status).toBe(302);
	});
});
