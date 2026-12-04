// Raw mode: a RawBody passed in place of a verb's request is sent exactly as given.
//
// Nothing is stamped, nothing is validated, none of the local refusals about the message
// run — and the body is still signed, still subject to the pre-signing hook, and its
// answer is still decoded into the verb's response schema. Driven against a peer that
// verifies the signature, so "signed" means a server accepted it.

import { describe } from "vitest";
import { RawBody, type ResourceQuery } from "../client/index.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { callError } from "./harness/client.ts";
import { verbAnswer, verifyAgent } from "./harness/exchange.ts";
import { expect, test } from "./harness/test.ts";

describe("RawBody", () => {
	test("sends bytes verbatim, signed, and decodes the answer", async ({ peer, client, agent }) => {
		// Not canonical JSON and missing everything the client would stamp.
		const bytes = new TextEncoder().encode('{ "uris" : ["https://site.test/a"] }');
		const resolver = verifyAgent(peer, agent);
		const result = await client(peer).discover(new RawBody(bytes));
		const received = peer.only();
		expect(resolver.calls).toEqual([agent.keyId]);
		expect(Array.from(received.body)).toEqual(Array.from(bytes));
		expect(received.verdict?.valid).toBe(true);
		expect(result.exchange).toBe(peer.host);
	});

	test("sends a string as its UTF-8 bytes and any other value as one JSON serialization", async ({
		peer,
		client,
		agent,
	}) => {
		verifyAgent(peer, agent, Answer.json({}));
		const catalog = client(peer, { role: "catalog" });
		await catalog.pushResources(new RawBody("not json at all"));
		await catalog.removeResources(new RawBody({ resources: [{ domain: "publisher.test", path: "/x" }] }));
		expect(peer.requests.map((s) => s.text())).toEqual([
			"not json at all",
			'{"resources":[{"domain":"publisher.test","path":"/x"}]}',
		]);
	});

	test("skips the validation and the local refusals a built request gets", async ({ peer, client, agent }) => {
		verifyAgent(peer, agent);
		const catalog = client(peer, { role: "catalog" });
		// No exchange: built, this is refused as not_sent before anything is signed.
		await expect(catalog.refreshCatalog({ tenant_id: "t" })).rejects.toMatchObject({ kind: "not_sent" });
		expect(peer.requests).toHaveLength(0);
		await catalog.refreshCatalog(new RawBody({ tenant_id: "t" }));
		expect(JSON.parse(peer.only().text())).toEqual({ tenant_id: "t" });
	});

	test("does not stamp ver, idempotency_key or requester", async ({ peer, client, agent }) => {
		verifyAgent(peer, agent, Answer.json({ ver: ProtocolVersion, report_id: "r-1" }));
		const endpointResolver = { resolveEndpoint: async () => peer.url };
		const answer = await client(peer, { endpointResolver }).reportUsage(new RawBody({ exchange: peer.host }));
		expect(JSON.parse(peer.only().text())).toEqual({ exchange: peer.host });
		expect(answer.report_id).toBe("r-1");
	});
});

describe("RawBody", () => {
	test("still routes a manifest-addressed verb by the body's exchange", async ({ peer, peers, client, agent }) => {
		const other = await peers("exchange-a");
		verifyAgent(other, agent);
		const dialled: string[] = [];
		const home = client(peer, {
			endpointResolver: {
				resolveEndpoint: async (host) => {
					dialled.push(host);
					return other.url;
				},
			},
		});
		await home.getAccountStatus(new RawBody(`{"exchange":"${other.host}"}`));
		expect(dialled).toEqual([other.host]);
		const failure = await callError(home.register(new RawBody("{}")));
		expect(failure.kind).toBe("not_sent");
	});

	test("replaces the offers of a purchase", async ({ peer, client, agent }) => {
		const answer = {
			ver: ProtocolVersion,
			items: [{ offer_id: "o-1", transaction_id: "tx-1", retrieval_endpoint: "https://edge.test/x" }],
		};
		verifyAgent(peer, agent, Answer.json(answer));
		const endpointResolver = { resolveEndpoint: async () => peer.url };
		const result = await client(peer, { endpointResolver }).execute(new RawBody({ items: [] }));
		expect(peer.only().text()).toBe('{"items":[]}');
		expect(result.items?.[0]?.transaction_id).toBe("tx-1");
		const broker = await client(peer, { role: "broker", endpointResolver }).execute(new RawBody("{}"));
		expect(broker.ver).toBe("1.0");
	});

	test("passes through the pre-signing hook", async ({ peer, client, agent }) => {
		verifyAgent(peer, agent, Answer.json({}));
		const catalog = client(peer, {
			role: "catalog",
			beforeSign: async (req) =>
				new Request(req.url, { method: "POST", headers: req.headers, body: `${await req.text()} ` }),
		});
		await catalog.pushResources(new RawBody("x"));
		expect(peer.only().text()).toBe("x ");
		expect(peer.only().verdict?.valid).toBe(true);
	});

	test("is decoded under strict decoding like any answer", async ({ peer, client }) => {
		peer.answer(Answer.json({ ver: ProtocolVersion, surprise: 1 }));
		const catalog = client(peer, { role: "catalog", strict: true });
		await expect(catalog.pushResources(new RawBody("{}"))).rejects.toMatchObject({ kind: "malformed" });
	});
});

describe("typed request inputs", () => {
	test("accept the generated request type as well as a plain record", async ({ peer, client, agent }) => {
		peer.answer(verbAnswer(peer.host));
		const typed: ResourceQuery = { exchange: peer.host, requester: agent.requester, uris: ["https://site.test/a"] };
		const loose: Record<string, unknown> = {
			exchange: peer.host,
			requester: agent.requester,
			uris: ["https://site.test/a"],
		};
		await client(peer).discover(typed);
		await client(peer).discover(loose);
		const [a, b] = peer.requests;
		expect(a?.text()).toBe(b?.text());
	});
});
