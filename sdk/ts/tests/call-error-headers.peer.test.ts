// ForaCallError.headers on the delivery fetch, against a live edge (harness/peernet.ts).
//
// The delivery fetch dials through the SSRF guard, so its edge is a peer on the peer
// network, reached through the fetch's own guarded dispatcher and trusted through `ca`.
// The rule is the one call-error-headers.test.ts states: an answer of status 400 or above
// carries its fields, a redirect carries none. Mirrors sdk/python/tests/test_call_error_headers.py.

import { describe, expect, it } from "vitest";

import { parseDiscoveryHint } from "../src/discovery-hint.ts";
import { POP_ACCEPT_SIGNATURE } from "../src/pop.ts";
import { AcceptSignatureHeader, ContentRulesHeader, ExchangeHeader } from "../src/wire.ts";
import { callError, deliveryAt, expectNotRendered, PROBE } from "./harness/client.ts";
import { startPeer } from "./harness/peernet.ts";

/** Fetches /doc from an edge that answers every request with `status`, `body` and
 * `headers`, and returns the ForaCallError the fetch fails with, once the edge has
 * received the request: a failure before it would carry no fields for another reason. */
async function refusedBy(status: number, body: string, headers: Record<string, string>) {
	const edge = await startPeer(() => ({ status, body, headers }));
	const err = await callError(deliveryAt(`${edge.url}/doc`, {}, { ca: edge.ca }));
	expect(edge.paths(), "the fetch never reached the edge").toEqual(["/doc"]);
	return err;
}

describe("the delivery fetch, against a live edge", () => {
	it("a refused proof is asked for again", async () => {
		const err = await refusedBy(401, JSON.stringify({ error: "unauthorized", reason: "pop_sig_invalid" }), {
			"content-type": "application/json",
			[AcceptSignatureHeader]: POP_ACCEPT_SIGNATURE,
		});
		expect(err.status).toBe(401);
		expect(err.headers.get(AcceptSignatureHeader)).toBe(POP_ACCEPT_SIGNATURE);
		expectNotRendered(err);
	});

	it("a 403 names where the terms are", async () => {
		const rules = "https://publisher.test/.well-known/fora.json";
		const err = await refusedBy(403, JSON.stringify({ error: "forbidden" }), {
			"content-type": "application/json",
			[ContentRulesHeader]: rules,
			[ExchangeHeader]: "exchange.test",
		});
		const hint = parseDiscoveryHint(err.status ?? 0, err.headers);
		expect([hint.contentRules, hint.contentRulesState]).toEqual([rules, "valid"]);
		expect([hint.exchange, hint.exchangeState]).toEqual(["exchange.test", "valid"]);
	});

	it("a redirect carries no fields", async () => {
		const err = await refusedBy(302, "", { location: `https://elsewhere.test/doc?token=${PROBE}`, "x-probe": PROBE });
		expect(err.kind).toBe("unreachable");
		expect([...err.headers]).toEqual([]);
	});
});
