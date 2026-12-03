// The delivery leg negotiates identity encoding, and refuses a coding it did not ask for,
// against a live edge (harness/peernet.ts). The RPC cases, and why the check exists, are in
// client-content-encoding.test.ts. Mirrors sdk/python/tests/test_client_bounds.py's
// encoding cases.
//
// The delivery leg builds its own header set, so it is asserted separately, and its
// refusal path carries the tightest bound in the client (4 KiB), so it is the site an
// unnegotiated coding overshoots furthest.

import { gzipSync } from "node:zlib";

import { describe, expect, it } from "vitest";

import { deliveryAt, expectCodingRefused, fetchFails } from "./harness/client.ts";
import { JSON_TYPE, writeAnswer } from "./harness/loopback.ts";
import { servePeer } from "./harness/peernet.ts";

describe("content coding on the delivery leg", () => {
	it("asks for identity rather than sending nothing", async () => {
		let negotiated: string | undefined;
		const edge = await servePeer((req, res) => {
			negotiated = req.headers["accept-encoding"];
			writeAnswer(res, { status: 200, body: "body", headers: JSON_TYPE });
		});
		await deliveryAt(`${edge.url}/x`, {}, { ca: edge.ca });
		expect(negotiated).toBe("identity");
	});

	it("refuses a coding it did not negotiate", async () => {
		const bomb = gzipSync(Buffer.alloc(64 * 1024 * 1024, 0x41));
		expectCodingRefused(
			await fetchFails(() => ({
				status: 200,
				body: bomb,
				headers: { "content-type": "application/json", "content-encoding": "gzip" },
			})),
		);
	});
});
