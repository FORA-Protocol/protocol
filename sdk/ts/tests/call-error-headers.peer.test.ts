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
import { expectNotRendered, PROBE } from "./harness/client.ts";
import { fetchFails } from "./harness/peernet.ts";

describe("the delivery fetch, against a live edge", () => {
	it("a refused proof is asked for again", async () => {
		const err = await fetchFails(() => ({
			status: 401,
			body: JSON.stringify({ error: "unauthorized", reason: "pop_sig_invalid" }),
			headers: { "content-type": "application/json", [AcceptSignatureHeader]: POP_ACCEPT_SIGNATURE },
		}));
		expect(err.status).toBe(401);
		expect(err.headers.get(AcceptSignatureHeader)).toBe(POP_ACCEPT_SIGNATURE);
		expectNotRendered(err);
	});

	it("a 403 names where the terms are", async () => {
		const rules = "https://publisher.test/.well-known/fora.json";
		const err = await fetchFails(() => ({
			status: 403,
			body: JSON.stringify({ error: "forbidden" }),
			headers: { "content-type": "application/json", [ContentRulesHeader]: rules, [ExchangeHeader]: "exchange.test" },
		}));
		const hint = parseDiscoveryHint(err.status ?? 0, err.headers);
		expect([hint.contentRules, hint.contentRulesState]).toEqual([rules, "valid"]);
		expect([hint.exchange, hint.exchangeState]).toEqual(["exchange.test", "valid"]);
	});

	it("a redirect carries no fields", async () => {
		const err = await fetchFails(() => ({
			status: 302,
			body: "",
			headers: { location: `https://elsewhere.test/doc?token=${PROBE}`, "x-probe": PROBE },
		}));
		expect(err.kind).toBe("unreachable");
		expect([...err.headers]).toEqual([]);
	});
});
