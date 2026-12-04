// The client negotiates identity encoding, and refuses a coding it did not ask for.
//
// Mirrors sdk/python/tests/test_client_bounds.py's encoding cases.
//
// Streaming under a running total is not by itself a bound. A decoder expands a whole raw
// read at once, so one decoded chunk can be far past the cap before the total can refuse
// it — measured in Python at 70 MiB of growth against a 1 MiB cap. Refusing a coding the
// client never negotiated is the check that holds at any chunk size.
//
// TypeScript has the same exposure from the other direction: undici does NOT decode a
// content coding, and per RFC 9110 §12.5.3 an absent Accept-Encoding means any coding is
// acceptable — so a client that sent nothing would be handed gzip octets, fail to parse
// them, and report the peer's fault for something the peer was entitled to do.

import { gzipSync } from "node:zlib";
import { describe } from "vitest";
import type { ForaCallError } from "../client/errors.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { callError } from "./harness/client.ts";
import { expect, test } from "./harness/test.ts";

/** The refusal of an answer in a coding the client did not ask for. */
function expectCodingRefused(failure: ForaCallError): void {
	expect(failure.kind).toBe("malformed");
	expect(String(failure.cause ?? "")).toContain("content-encoding");
}

const REPORTED = { ver: ProtocolVersion, report_id: "r" };

describe("content coding", () => {
	// Driven through a verb, which owns the header set, so the negotiation reaches the wire.
	test("the client asks for identity rather than sending nothing", async ({ peer, client }) => {
		peer.answer(Answer.json({ ver: ProtocolVersion, exchange: peer.host }));
		await client(peer).discover({ exchange: peer.host });
		expect(peer.only().header("accept-encoding")).toBe("identity");
	});

	// The delivery leg builds its own header set, so it is asserted separately.
	test("the delivery leg asks for identity too", async ({ peer, client }) => {
		peer.answer(Answer.bytes("body", 200, { "content-type": "application/json" }));
		await client(peer)
			.fetch(peer.urlFor("/x"))
			.catch(() => undefined);
		expect(peer.only().header("accept-encoding")).toBe("identity");
	});

	test("a coding the client did not negotiate is refused", async ({ peer, client }) => {
		// 200 MiB of gzip: undici would hand this back as raw octets, and no running total
		// over them would say anything useful about the answer.
		const bomb = gzipSync(Buffer.alloc(200 * 1024 * 1024, 0x41));
		peer.answer(Answer.bytes(bomb, 200, { "content-type": "application/json", "content-encoding": "gzip" }));
		const guarded = client(peer, { endpointResolver: { resolveEndpoint: async () => peer.url } });
		expectCodingRefused(await callError(guarded.reportUsage({ exchange: peer.host, transaction_id: "t-1" })));
	});

	// The DELIVERY leg, which the cases above do not reach. Its refusal path carries the
	// tightest bound in the client — 4 KiB — so it is the site an unnegotiated coding
	// overshoots furthest, and it was the one with no test at all.
	test("the delivery leg refuses one too", async ({ peer, client }) => {
		const bomb = gzipSync(Buffer.alloc(64 * 1024 * 1024, 0x41));
		peer.answer(Answer.bytes(bomb, 200, { "content-type": "application/json", "content-encoding": "gzip" }));
		expectCodingRefused(await callError(client(peer).fetch(peer.urlFor("/x"))));
	});

	test("an identity coding, and no coding at all, are both fine", async ({ peer, client }) => {
		const guarded = client(peer, { endpointResolver: { resolveEndpoint: async () => peer.url } });
		for (const headers of [{ "content-encoding": "identity" }, {}]) {
			peer.answer(Answer.json(REPORTED, 200, headers));
			await expect(guarded.reportUsage({ exchange: peer.host, transaction_id: "t-1" })).resolves.toBeDefined();
		}
		expect(peer.requests).toHaveLength(2);
	});
});
