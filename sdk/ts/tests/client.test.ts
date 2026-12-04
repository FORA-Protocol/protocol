// The FORA client's verbs (TypeScript side) — mirror of the sdk/go connect suite.
//
// Driven against a peer on the peer network: what is under test is the protocol behaviour —
// the URL, the envelope, the routing, the verification and the failure taxonomy. The default
// dialing seam is exercised where its own obligations live (redirects refused, the body
// bound), which is a different file's job.

import { describe } from "vitest";
import { NOT_CANONICAL_WIRE_NAMING } from "../client/index.ts";
import { verifyOfferAcceptance, verifyRequestAcceptance } from "../src/acceptance.ts";
import { AGENT_KEY_HEADER, verifyAgentBinding } from "../src/pop.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { callError, unverifiedOffer, VERB_ANSWER } from "./harness/client.ts";
import { type ClientFixtures, clientAnswering, discoverFails } from "./harness/clients.ts";
import type { Exchange } from "./harness/exchange.ts";
import { expect, type Fixtures, test } from "./harness/test.ts";

/** A discovery answer from `peer`, which each verb's default (not strict) read accepts,
 * carrying `members`. */
const verbAnswer = (peer: { host: string }, members: Record<string, unknown> = {}) => ({
	...VERB_ANSWER,
	exchange: peer.host,
	...members,
});

/** A client of `exchange` whose every call is answered with a discovery of it carrying
 * `members`; each offer's key resolves to `publicKey` when one is given. */
function discoveryClient(fx: ClientFixtures, members: Record<string, unknown>, publicKey?: Uint8Array<ArrayBuffer>) {
	const keys = publicKey === undefined ? {} : { resolveOfferKey: async () => publicKey };
	return clientAnswering(fx, verbAnswer(fx.peer, members), 200, keys);
}

/** discoveryClient for the Exchange fixture, carrying the members `members` makes of one offer
 * that Exchange signed. */
async function offerDiscovery(
	fx: Pick<Fixtures, "exchange" | "client">,
	members: (offer: Record<string, unknown>) => Record<string, unknown>,
) {
	const { offer, publicKey } = await fx.exchange.offer();
	return discoveryClient({ peer: fx.exchange, client: fx.client }, members(offer), publicKey);
}

describe("discover", () => {
	test("addresses the Connect unary path and stamps the envelope it owns", async ({ peer, agent, client }) => {
		const c = clientAnswering({ peer, client }, verbAnswer(peer), 200, { base: `${peer.url}/` });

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
		const c = clientAnswering({ peer, client }, verbAnswer(peer));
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
		const c = clientAnswering({ peer, client }, verbAnswer(peer, { rate_limit: rateLimit }));

		const result = await c.discover({ exchange: peer.host });

		expect(result.rateLimit).toBeDefined();
		expect(result.rateLimit?.limit, "a string-spelled int32 reached the caller").toBe(300);
		expect(result.rateLimit?.remaining).toBe(299);
		expect(result.rateLimit, "an undeclared member reached the caller").not.toHaveProperty("vendor_extra");
		// Not ".123000Z", and not re-rendered to any other equivalent spelling.
		expect(result.rateLimit?.reset_at).toBe("2099-01-01T00:00:00.123Z");
	});

	test("reports no rate limit when the responder sent none", async ({ peer, client }) => {
		const c = clientAnswering({ peer, client }, verbAnswer(peer));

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
			{ ...verbAnswer(peer), offerGroups: [{ uri: "https://site.test/a", offers: [] }] },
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

describe("execute", () => {
	test("sends the reflected offer and an acceptance that verifies", async ({ exchange, agent, client }) => {
		const { offer, verified: accepted } = await exchange.offer();
		const c = clientAnswering({ peer: exchange, client }, { ver: ProtocolVersion });

		await c.execute(accepted, { idempotencyKey: "idem-1" });

		const seen = exchange.only();
		const body = seen.json();
		expect(seen.path).toBe("/fora.v1.ExchangeService/ExecuteTransaction");
		expect(body.idempotency_key).toBe("idem-1");
		const items = body.items as Array<Record<string, unknown>>;
		expect(items[0]?.offer).toEqual(offer);
		const acceptance = items[0]?.agent_acceptance as Record<string, string>;
		// An Exchange checks this, so a request without a verifying one can only ever be
		// refused — asserting it here is what makes the verb useful rather than merely sent.
		await expect(
			verifyOfferAcceptance(
				{
					offerSig: offer.signature as string,
					requesterId: agent.requester.id,
					requesterDomain: agent.requester.domain,
					idempotencyKey: "idem-1",
				},
				acceptance.signature as string,
				agent.keys.public,
			),
		).resolves.toBe(true);
		// The request-level acceptance travels beside the per-item one. The wire
		// payload must spell exactly what was signed, and the signature must
		// verify the way a receiving Exchange would check it.
		const requestAcceptance = body.agent_request_acceptance as Record<string, unknown>;
		expect(requestAcceptance.payload).toEqual({
			items: [{ offer_sig: offer.signature, exchange: exchange.host }],
			requester_id: agent.requester.id,
			requester_domain: agent.requester.domain,
			idempotency_key: "idem-1",
		});
		expect(requestAcceptance.signature_algorithm).toBe("EdDSA");
		await expect(
			verifyRequestAcceptance(
				{
					items: [{ offerSig: offer.signature as string, exchange: exchange.host }],
					requesterId: agent.requester.id,
					requesterDomain: agent.requester.domain,
					idempotencyKey: "idem-1",
				},
				requestAcceptance.signature as string,
				agent.keys.public,
			),
		).resolves.toBe(true);
	});

	test("omits the request acceptance when the offer names no exchange", async ({ exchange, client }) => {
		// An offer with no exchange cannot appear in a request-acceptance item
		// (the item requires a recipient), so the client sends the request
		// without the field. A wire-valid offer always names its exchange, so
		// this path is reachable only through verification "off" — surfaced the
		// same way the unsigned-offer test does, with request validation off
		// for the same reason.
		const surfaced = await unverifiedOffer(await exchange.sign("offer-1", ""));
		const c = clientAnswering({ peer: exchange, client }, { ver: ProtocolVersion }, 200, { validation: "off" });

		await c.execute(surfaced, {
			idempotencyKey: "idem-1",
		});

		expect(exchange.only().json()).not.toHaveProperty("agent_request_acceptance");
	});

	test("mints a fresh idempotency key when none is pinned", async ({ exchange, client }) => {
		const { verified: accepted } = await exchange.offer();
		const c = clientAnswering({ peer: exchange, client }, { ver: ProtocolVersion });

		await c.execute(accepted);
		await c.execute(accepted);

		const first = exchange.requests[0]?.json().idempotency_key;
		const second = exchange.requests[1]?.json().idempotency_key;
		expect(first).toBeTypeOf("string");
		// A fresh key per call: reusing one would read to the server as a replay of the
		// same purchase, which is a decision only the caller may make.
		expect(first).not.toBe(second);
	});
});

describe("the offer-derived leg", () => {
	// A client of the home peer whose verbs route through `resolveEndpoint` to the exchange.
	const homeClient = (fx: ClientFixtures & { exchange: Exchange }, resolveEndpoint = async () => fx.exchange.url) => {
		fx.exchange.answer(Answer.json({ ver: ProtocolVersion, report_id: "r-1", dispute_id: "d-1" }));
		return fx.client(fx.peer, { endpointResolver: { resolveEndpoint } });
	};

	test("routes a usage report to the Exchange the report itself names", async ({ peer, exchange, client }) => {
		const c = homeClient({ peer, exchange, client });

		await c.reportUsage({ exchange: exchange.host, transaction_id: "t-1" });

		// Never the configured home Exchange: the destination came off the signed message.
		expect(exchange.only().path).toBe("/fora.v1.ExchangeService/ReportUsage");
		expect(peer.requests).toEqual([]);
		const body = exchange.only().json();
		expect(body.ver).toBe("1.0");
		expect(body.idempotency_key).toBeTypeOf("string");
	});

	test("keeps an idempotency key the caller already put on the message", async ({ peer, exchange, client }) => {
		const c = homeClient({ peer, exchange, client });

		await c.reportUsage({ exchange: exchange.host, idempotency_key: "mine" });

		// Discarding it would turn each of the caller's retries into a fresh report, which
		// is the double-counting the field exists to prevent.
		expect(exchange.only().json().idempotency_key).toBe("mine");
	});

	test("routes a dispute the same way", async ({ peer, exchange, client }) => {
		const c = homeClient({ peer, exchange, client });

		await c.dispute({
			exchange: exchange.host,
			transaction_id: "t-1",
			report_id: "r-1",
			reason: "DISPUTE_REASON_DELIVERY_FAILED",
		});

		expect(exchange.only().path).toBe("/fora.v1.ExchangeService/DisputeTransaction");
	});

	test("refuses to resolve anything but a bare domain, before anything is sent", async ({ peer, exchange, client }) => {
		const c = homeClient({ peer, exchange, client });

		for (const target of ["", "issuer.test/path", "https://issuer.test"]) {
			const err = await callError(c.reportUsage({ exchange: target }));
			expect(err.kind).toBe("not_sent");
		}
		expect(exchange.requests).toHaveLength(0);
	});

	test("tells a resolver's verdict from its transport failure", async ({ peer, exchange, client }) => {
		const verdict = homeClient({ peer, exchange, client }, async () => {
			const { NoEndpoint } = await import("../resolvers/errors.ts");
			throw new NoEndpoint("issuer.test advertises no endpoint");
		});
		await expect(verdict.reportUsage({ exchange: exchange.host })).rejects.toMatchObject({ kind: "not_sent" });

		const flaky = homeClient({ peer, exchange, client }, async () => {
			throw new Error("dial tcp: connection refused");
		});
		// A momentary outage must not read as "we declined to send this, do not retry" —
		// that would permanently drop a usage report.
		await expect(flaky.reportUsage({ exchange: exchange.host })).rejects.toMatchObject({ kind: "unreachable" });
	});

	test("does not send when the manifest's version is refused", async ({ peer, exchange, client }) => {
		// A manifest whose version the reader refuses is a VERDICT: the manifest was
		// fetched and parsed, and nothing about a retry changes the version served.
		// Mirrors the Go taxonomy test for the same refusal.
		const { ManifestVersionRefused } = await import("../resolvers/errors.ts");
		const c = homeClient({ peer, exchange, client }, async () => {
			throw new ManifestVersionRefused('ver "2.0" has major 2, accept major 1');
		});
		const err = await callError(c.reportUsage({ exchange: exchange.host }));
		expect(err.kind).toBe("not_sent");
		// The route flattens the resolver's error into the cause message; the
		// refusal's wording must survive so an operator can tell it from an outage.
		expect((err.cause as Error).message).toContain("accept major 1");
		expect(exchange.requests).toHaveLength(0);
	});
});

describe("the broker face", () => {
	test("refuses locally when no requester is configured", async ({ peers, client }) => {
		const broker = client(await peers("broker"), { role: "broker", requester: undefined });
		await expect(broker.resolve({})).rejects.toMatchObject({ kind: "malformed" });
	});

	test("carries the whole-call absence reason as an answer, not a failure", async ({ peers, client }) => {
		const broker = await peers("broker");
		broker.answer(Answer.json({ ver: ProtocolVersion, absence_reason: "OFFER_ABSENCE_REASON_NOT_IN_CATALOG" }));

		const result = await client(broker, { role: "broker" }).resolve({ uris: ["https://site.test/a"] });

		expect(broker.only().path).toBe("/fora.v1.BrokerService/Resolve");
		expect(result.absenceReason).toBe("OFFER_ABSENCE_REASON_NOT_IN_CATALOG");
		expect(result.groups).toEqual([]);
		// A DiscoveryResponse names no single Exchange; each offer carries its own.
		expect(result.exchange).toBe("");
	});
});

describe("outbound validation", () => {
	test("refuses a request the server could only reject, before signing or sending it", async ({ peer, client }) => {
		const c = clientAnswering({ peer, client }, verbAnswer(peer));

		// ResourceQuery.exchange is required: the contract makes every addressed request
		// name its recipient, so a query without one has exactly one possible answer.
		await expect(c.discover({})).rejects.toMatchObject({ kind: "malformed" });
		expect(peer.requests).toHaveLength(0);
	});

	test("sends it anyway when the caller turns validation off", async ({ peer, client }) => {
		const c = clientAnswering({ peer, client }, verbAnswer(peer), 200, { validation: "off" });

		await c.discover({});

		expect(peer.requests).toHaveLength(1);
	});
});

describe("fetch", () => {
	test("refuses without the signer the delivery URL is bound to", async ({ peer, client }) => {
		const c = client(peer, { signer: undefined });
		await expect(c.fetch(peer.urlFor("/x"))).rejects.toMatchObject({
			kind: "not_signable",
		});
	});

	const withouts = [
		["the agent's key directory", "signatureAgent"],
		["the public half it has to present", "agentPublicKey"],
	] as const;
	for (const [missing, option] of withouts) {
		test(`refuses a bound fetch without ${missing}`, async ({ peer, client }) => {
			const c = client(peer, { [option]: undefined });
			await expect(c.fetch(peer.urlFor("/x"))).rejects.toMatchObject({
				kind: "not_signable",
			});
		});
	}

	// The protocol carries ONE agent identity: agent_identity_hash is the thumbprint of
	// the request-signing key and the delivery URL is bound to it, so a proof minted under
	// any other key presents an identity the URL was not issued to and the edge refuses
	// it. This drives a real fetch and reads the key the client actually presented.
	test("proves possession of the SIGNER's key, not a second one", async ({ peer, agent, client }) => {
		peer.answer(Answer.bytes("body", 200, { "content-type": "text/plain" }));

		await client(peer).fetch(peer.urlFor("/x"));

		const req = peer.only();
		const presented = req.header(AGENT_KEY_HEADER);
		const proof = new Headers(req.headers.map(([name, value]): [string, string] => [name, value]));
		expect(presented, "no proof header reached the edge").toBeDefined();
		expect(presented).toBe(Buffer.from(agent.keys.pub).toString("base64url"));

		// The proof is a Web Bot Auth signature: it names the agent's directory, carries a
		// 64-byte nonce, and verifies for the agent the URL is bound to.
		expect(proof.get("signature-agent")).toBe(`sig1="${agent.directoryUrl}"`);
		expect(/;nonce="([^"]*)"/.exec(proof.get("signature-input") ?? "")?.[1]).toHaveLength(86);
		const verdict = await verifyAgentBinding({
			url: req.url,
			method: "GET",
			headers: proof,
			agentId: agent.keys.thumbprint,
		});
		expect(verdict).toEqual({ ok: true, signatureAgent: agent.directoryUrl });
	});
});
