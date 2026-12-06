// The sizes and timeouts a client is built with cannot remove a cap.
//
// A value of NaN or Infinity compares false against every bound, so a body of any size is not
// "over" a NaN cap and a deadline of Infinity never fires; a zero or negative size or time
// bounds nothing sensible, and a size is a whole number of bytes. Each is refused with a
// TypeError that names the option, when the client is built, on every face. The RPC read cap may
// only be lowered: every answer is read under it.

import { describe } from "vitest";
import {
	createAdminClient,
	createBrokerClient,
	createCatalogClient,
	createClient,
	DEFAULT_MAX_RPC_READ_BYTES,
} from "../client/index.ts";
import { Answer } from "./harness/answers.ts";
import { NOT_A_BOUND } from "./harness/bounds.ts";
import { callError, thrown } from "./harness/client.ts";
import { expect, test } from "./harness/test.ts";

const FACES = {
	agent: createClient,
	broker: createBrokerClient,
	admin: createAdminClient,
	catalog: createCatalogClient,
};

const TIMES = ["callTimeoutMs", "contentTimeoutMs"] as const;
const SIZES = ["maxRPCReadBytes", "maxContentBytes"] as const;

describe("a time that is no time is refused when the client is built", () => {
	for (const [face, create] of Object.entries(FACES)) {
		for (const option of TIMES) {
			for (const [what, value] of NOT_A_BOUND) {
				test(`${face}: ${option} = ${what}`, () => {
					const err = thrown(() => create("https://exchange.test", { [option]: value }), TypeError);
					expect(err.message).toContain(option);
				});
			}
		}
	}
});

describe("a size that is no size is refused when the client is built", () => {
	for (const option of SIZES) {
		for (const [what, value] of [...NOT_A_BOUND, ["a fraction", 1.5] as const]) {
			test(`${option} = ${what}`, () => {
				const err = thrown(() => createClient("https://exchange.test", { [option]: value }), TypeError);
				expect(err.message).toContain(option);
			});
		}
	}

	test("the RPC read cap can be lowered and never raised", () => {
		expect(() => createClient("https://exchange.test", { maxRPCReadBytes: DEFAULT_MAX_RPC_READ_BYTES })).not.toThrow();
		expect(() => createClient("https://exchange.test", { maxRPCReadBytes: 1 })).not.toThrow();
		const err = thrown(
			() => createClient("https://exchange.test", { maxRPCReadBytes: DEFAULT_MAX_RPC_READ_BYTES + 1 }),
			TypeError,
		);
		expect(err.message).toContain("maxRPCReadBytes");
	});

	test("a positive whole content size and a positive finite time are the application's own policy", () => {
		expect(() =>
			createClient("https://exchange.test", {
				maxContentBytes: 2 ** 40,
				contentTimeoutMs: 3_600_000,
				callTimeoutMs: 1,
			}),
		).not.toThrow();
	});
});

describe("a lowered RPC read cap holds", () => {
	test("an answer over it is refused as too_large", async ({ peer, client }) => {
		peer.answer(Answer.json({ ver: "1.0", exchange: peer.host, padding: "x".repeat(4096) }));
		const err = await callError(client(peer, { maxRPCReadBytes: 1024 }).discover({ exchange: peer.host }));
		expect(err.kind).toBe("too_large");
	});
});
