// A send the caller supplies carries the bytes, and the SDK's checks of the answer still run.
//
// What the caller replaces is the dial: the address check and TLS. What an answer owes the
// protocol is not the dial's: the body bound, and the content coding nobody asked for (the client
// negotiates identity, so a coding on the answer is the peer ignoring that negotiation, or a send
// that decompressed and left its header). Both are enforced above the send, so a send that skips
// them cannot hand back what the shipped one refuses.

import { describe } from "vitest";
import type { UnaryResponse, UnarySend } from "../client/index.ts";
import { utf8Bytes } from "../src/base64url.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { callError, EXCHANGE_HOST, expectCodingRefused } from "./harness/client.ts";
import { expect, test } from "./harness/test.ts";

const ANSWER = { ver: ProtocolVersion, exchange: EXCHANGE_HOST };

/** A send that answers `response` and records the request it was handed. */
function answering(response: UnaryResponse): { send: UnarySend; calls: () => number } {
	let calls = 0;
	return {
		send: async () => {
			calls += 1;
			return response;
		},
		calls: () => calls,
	};
}

describe("the body bound holds above a supplied send", () => {
	test("an answer over the RPC read cap is refused as too_large, whichever leg the send serves", async ({
		peer,
		client,
	}) => {
		const big = JSON.stringify({ ...ANSWER, padding: "x".repeat(4096) });
		const home = answering({ status: 200, body: big });
		const err = await callError(
			client(peer, { send: home.send, maxRPCReadBytes: 1024 }).discover({ exchange: peer.host }),
		);
		expect(home.calls(), "the supplied send was the one that answered").toBe(1);
		expect(err.kind).toBe("too_large");
	});

	test("an answer at the cap is read: the control that the bound is not simply refusing everything", async ({
		peer,
		client,
	}) => {
		const body = JSON.stringify(ANSWER);
		const home = answering({ status: 200, body });
		const read = await client(peer, {
			send: home.send,
			maxRPCReadBytes: utf8Bytes(body).length,
		}).discover({
			exchange: peer.host,
		});
		expect(read.exchange).toBe(EXCHANGE_HOST);
	});

	test("the bound is on the bytes, not the characters", async ({ peer, client }) => {
		// "é" is one character and two bytes: the body is under the cap in characters and over it in bytes.
		const body = JSON.stringify({ ...ANSWER, padding: "é".repeat(600) });
		expect(body.length).toBeLessThan(1024);
		const err = await callError(
			client(peer, { send: answering({ status: 200, body }).send, maxRPCReadBytes: 1024 }).discover({
				exchange: peer.host,
			}),
		);
		expect(err.kind).toBe("too_large");
	});
});

describe("a content coding nobody asked for is refused above a supplied send", () => {
	for (const coding of ["gzip", "br", "deflate"]) {
		test(`${coding}: a send that leaves its header on the answer is refused as malformed`, async ({ peer, client }) => {
			const headers = new Headers({ "content-encoding": coding });
			const err = await callError(
				client(peer, { send: answering({ status: 200, body: JSON.stringify(ANSWER), headers }).send }).discover({
					exchange: peer.host,
				}),
			);
			expectCodingRefused(err);
		});
	}

	test("identity is no coding: the control", async ({ peer, client }) => {
		const headers = new Headers({ "content-encoding": "identity" });
		const read = await client(peer, {
			send: answering({ status: 200, body: JSON.stringify(ANSWER), headers }).send,
		}).discover({
			exchange: peer.host,
		});
		expect(read.exchange).toBe(EXCHANGE_HOST);
	});
});
