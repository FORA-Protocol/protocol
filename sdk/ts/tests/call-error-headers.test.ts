// ForaCallError.headers: the header fields of a refusal, and only of a refusal.
//
// A peer's error answer says what it wants next in its header fields: a Web Bot Auth
// verifier names the signature it requires in Accept-Signature, a draining gateway sets
// Retry-After, a delivery edge's 403 carries the discovery headers. `headers` carries them
// for an answer of status 400 or above, on both legs. Every other failure carries none: a
// local one, a transport one, a 2xx this client could not read, and a refused redirect,
// whose Location names a URL the peer chose.
//
// The constructor owns the rule, so every case below is the same rule seen from a different
// site that builds the failure. Mirrors sdk/python/tests/test_call_error_headers.py.
import { describe } from "vitest";
import { ForaCallError } from "../client/errors.ts";
import { answerHeaders, decodeResponse, type UnaryResponse } from "../client/transport.ts";
import { acceptSignature } from "../core/wba.ts";
import { parseDiscoveryHint } from "../src/discovery-hint.ts";
import { POP_ACCEPT_SIGNATURE } from "../src/pop.ts";
import { AcceptSignatureHeader, ContentRulesHeader, ExchangeHeader } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { callError, thrownCallError } from "./harness/client.ts";
import { unauthenticated } from "./harness/signed-peer.ts";
import { expect, test } from "./harness/test.ts";

const UNAUTHENTICATED = JSON.stringify(unauthenticated("the request is not signed"));
// A value no message carries by accident, so its absence from `message` is evidence.
const PROBE = "probe-6c1f0e";

function expectNotRendered(err: ForaCallError): void {
	for (const [name, value] of err.headers) {
		expect(err.message, `the message renders ${name}`).not.toContain(value);
	}
}

function answer(status: number, body: string, fields: Record<string, string> = {}): UnaryResponse {
	return { status, body, headers: new Headers(fields) };
}

describe("the rule, at the constructor", () => {
	for (const status of [undefined, 200, 204, 302, 304, 399]) {
		test(`status ${String(status)} carries no fields`, () => {
			const err = new ForaCallError({
				kind: "refused",
				op: "op",
				...(status !== undefined ? { status } : {}),
				headers: new Headers({ "X-Probe": PROBE }),
			});
			expect([...err.headers]).toEqual([]);
		});
	}

	for (const status of [400, 401, 403, 429, 503]) {
		test(`status ${status} carries a copy of its fields`, () => {
			const fields = new Headers({ "X-Probe": PROBE });
			const err = new ForaCallError({ kind: "refused", op: "op", status, headers: fields });
			fields.set("X-Probe", "changed");
			expect(err.headers.get("X-Probe")).toBe(PROBE);
			// Read case-insensitively, as HTTP header fields are.
			expect(err.headers.get("x-probe")).toBe(PROBE);
		});
	}

	test("no fields given carries none", () => {
		expect([...new ForaCallError({ kind: "refused", op: "op", status: 401 }).headers]).toEqual([]);
	});

	test("the fields are never rendered", () => {
		const err = new ForaCallError({
			kind: "refused",
			op: "op",
			status: 401,
			headers: new Headers({ "X-Probe": PROBE }),
		});
		expectNotRendered(err);
	});
});

describe("answerHeaders", () => {
	test("reads a field sent on several lines as one joined value", () => {
		const headers = answerHeaders({ "x-probe": [`${PROBE}-first`, `${PROBE}-second`] });
		expect(headers.get("X-Probe")).toBe(`${PROBE}-first, ${PROBE}-second`);
	});

	test("leaves out a value the Headers type cannot hold, and keeps the rest", () => {
		// undici decodes values as UTF-8; Headers refuses a character above U+00FF.
		const headers = answerHeaders({ "x-euro": "price €", "x-probe": PROBE, "x-absent": undefined });
		expect(headers.get("x-euro")).toBeNull();
		expect(headers.get("x-absent")).toBeNull();
		expect(headers.get("x-probe")).toBe(PROBE);
	});
});

describe("every site that builds a failure from an RPC answer", () => {
	test("an envelope refusal names what the verifier requires", () => {
		const err = thrownCallError(() =>
			decodeResponse("discover", answer(401, UNAUTHENTICATED, { [AcceptSignatureHeader]: acceptSignature(false) })),
		);
		expect(err.kind).toBe("refused");
		expect(err.status).toBe(401);
		expect(err.headers.get(AcceptSignatureHeader)).toBe(acceptSignature(false));
		expectNotRendered(err);
	});

	test("a draining gateway says when to come back", () => {
		const err = thrownCallError(() => decodeResponse("discover", answer(503, "draining", { "retry-after": "86400" })));
		expect(err.kind).toBe("unreachable");
		expect(err.headers.get("Retry-After")).toBe("86400");
	});

	test("a strictly refused envelope keeps its fields", () => {
		const envelope = JSON.stringify(unauthenticated("not signed", { bogus: true }));
		const err = thrownCallError(() =>
			decodeResponse("discover", answer(401, envelope, { [AcceptSignatureHeader]: acceptSignature(false) }), true),
		);
		expect(err.kind).toBe("malformed");
		expect(err.code).toBe("unauthenticated");
		expect(err.status).toBe(401);
		expect(err.headers.get(AcceptSignatureHeader)).toBe(acceptSignature(false));
	});

	test("a refusal nested too deep keeps its fields", () => {
		const err = thrownCallError(() =>
			decodeResponse("discover", answer(400, "[".repeat(40) + "]".repeat(40), { "x-probe": PROBE })),
		);
		expect(err.kind).toBe("malformed");
		expect(err.status).toBe(400);
		expect(err.headers.get("x-probe")).toBe(PROBE);
	});

	test("a refused redirect carries no fields", () => {
		const err = thrownCallError(() =>
			decodeResponse(
				"discover",
				answer(302, "", { location: `https://elsewhere.test/next?token=${PROBE}`, "x-probe": PROBE }),
			),
		);
		expect(err.kind).toBe("unreachable");
		expect(err.status).toBe(302);
		expect([...err.headers]).toEqual([]);
	});

	test("a 2xx that is not JSON carries no fields", () => {
		const err = thrownCallError(() => decodeResponse("discover", answer(200, "<html></html>", { "x-probe": PROBE })));
		expect(err.kind).toBe("malformed");
		expect([...err.headers]).toEqual([]);
	});

	test("a send that returns no fields yields a refusal carrying none", () => {
		const err = thrownCallError(() => decodeResponse("discover", { status: 401, body: UNAUTHENTICATED }));
		expect(err.status).toBe(401);
		expect([...err.headers]).toEqual([]);
	});
});

// ---------------------------------------------------------------------------
// Over a real socket, through the default send
// ---------------------------------------------------------------------------

describe("the RPC leg, over a socket", () => {
	test("a refusal carries its Accept-Signature", async ({ peer, client }) => {
		peer.answer(
			Answer.bytes(UNAUTHENTICATED, 401, {
				"content-type": "application/json",
				[AcceptSignatureHeader]: acceptSignature(false),
			}),
		);

		const err = await callError(client(peer).discover({ exchange: peer.host }));

		expect(err.status).toBe(401);
		expect(err.headers.get(AcceptSignatureHeader)).toBe(acceptSignature(false));
	});

	test("a field sent on two lines reads as one joined value", async ({ peer, client }) => {
		peer.answer(
			Answer.bytes(JSON.stringify({ code: "invalid_argument", message: "no" }), 400, {
				"content-type": "application/json",
				"x-probe": [`${PROBE}-first`, `${PROBE}-second`],
			}),
		);

		const err = await callError(client(peer).discover({ exchange: peer.host }));

		expect(err.headers.get("X-Probe")).toBe(`${PROBE}-first, ${PROBE}-second`);
	});

	test("a refusal in a coding it was not asked for keeps its fields", async ({ peer, client }) => {
		peer.answer(Answer.bytes("\u001f\u008b", 401, { "content-encoding": "gzip", "x-probe": PROBE }));

		const err = await callError(client(peer).discover({ exchange: peer.host }));

		expect(err.kind).toBe("malformed");
		expect(err.status).toBe(401);
		expect(err.headers.get("x-probe")).toBe(PROBE);
	});
});

describe("the delivery fetch, over a socket", () => {
	test("a refused proof is asked for again", async ({ peer, client }) => {
		peer.answer(
			Answer.bytes(JSON.stringify({ error: "unauthorized", reason: "pop_sig_invalid" }), 401, {
				"content-type": "application/json",
				[AcceptSignatureHeader]: POP_ACCEPT_SIGNATURE,
			}),
		);

		const err = await callError(client(peer).fetch(peer.urlFor("/doc")));

		expect(err.status).toBe(401);
		expect(err.headers.get(AcceptSignatureHeader)).toBe(POP_ACCEPT_SIGNATURE);
		expectNotRendered(err);
	});

	test("a 403 names where the terms are", async ({ peer, client }) => {
		const rules = "https://publisher.test/.well-known/fora.json";
		peer.answer(
			Answer.bytes(JSON.stringify({ error: "forbidden" }), 403, {
				"content-type": "application/json",
				[ContentRulesHeader]: rules,
				[ExchangeHeader]: peer.host,
			}),
		);

		const err = await callError(client(peer).fetch(peer.urlFor("/doc")));

		const hint = parseDiscoveryHint(err.status ?? 0, err.headers);
		expect([hint.contentRules, hint.contentRulesState]).toEqual([rules, "valid"]);
		expect([hint.exchange, hint.exchangeState]).toEqual([peer.host, "valid"]);
	});

	test("a redirect carries no fields", async ({ peer, client }) => {
		peer.answer(Answer.bytes("", 302, { location: `https://elsewhere.test/doc?token=${PROBE}`, "x-probe": PROBE }));

		const err = await callError(client(peer).fetch(peer.urlFor("/doc")));

		expect(err.kind).toBe("unreachable");
		expect([...err.headers]).toEqual([]);
	});
});
