// Envelope details the three clients have to agree on, and one URL join.
//
// Each of these was a place TypeScript answered differently from Go and Python for a
// reason no one had chosen.
import { describe, expect, it } from "vitest";

import { rpcURL } from "../client/transport.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { EXCHANGE_HOST, EXCHANGE_URL, REQUESTER, recordingSend } from "./harness/client.ts";

describe("the RPC path is joined onto the base, not concatenated", () => {
	const target = { service: "fora.v1.ExchangeService", method: "DiscoverResources" };
	const path = "/fora.v1.ExchangeService/DiscoverResources";

	it("a plain base", () => {
		expect(rpcURL({ ...target, baseURL: "https://x.test" })).toBe(`https://x.test${path}`);
	});

	it("a trailing slash is not doubled", () => {
		expect(rpcURL({ ...target, baseURL: "https://x.test/" })).toBe(`https://x.test${path}`);
	});

	it("a base with a path keeps it", () => {
		expect(rpcURL({ ...target, baseURL: "https://x.test/v1" })).toBe(`https://x.test/v1${path}`);
	});

	// Concatenated, this left the RPC path inside the query string and the call reached
	// the origin's root — a signed request at an address nobody chose.
	it("a base carrying a query does not swallow the path", () => {
		const url = new URL(rpcURL({ ...target, baseURL: "https://x.test?a=1" }));
		expect(url.pathname).toBe(path);
		expect(url.search).toBe("");
	});

	it("a base carrying a fragment does not either", () => {
		const url = new URL(rpcURL({ ...target, baseURL: "https://x.test#frag" }));
		expect(url.pathname).toBe(path);
		expect(url.hash).toBe("");
	});
});

describe("an empty pinned idempotency key is no key", () => {
	// `??` treated "" as a value and sent it, which fails the message's own min(1). Go
	// (`!= ""`) and Python (`or`) both fall through to the next source.
	it("falls through to a minted one", async () => {
		const { createClient } = await import("../client/index.ts");
		// report usage is the offer-derived leg, so it dials through guardedSend.
		const { send, seen } = recordingSend({ ver: ProtocolVersion, report_id: "r" });
		const client = createClient(EXCHANGE_URL, {
			requester: REQUESTER,
			send,
			guardedSend: send,
			endpointResolver: { resolveEndpoint: async (h: string) => `https://${h}` },
		});
		await client.reportUsage({ exchange: EXCHANGE_HOST, transaction_id: "t-1" }, { idempotencyKey: "" });
		const sent = JSON.parse(new TextDecoder().decode(seen[0]?.body)) as Record<string, unknown>;
		const key = sent.idempotency_key;
		expect(typeof key).toBe("string");
		expect(key).not.toBe("");
	});
});
