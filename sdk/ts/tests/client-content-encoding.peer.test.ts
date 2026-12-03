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

import { deliveryAt, expectCodingRefused } from "./harness/client.ts";
import { JSON_TYPE } from "./harness/loopback.ts";
import { fetchFails, startPeer } from "./harness/peernet.ts";

describe("content coding on the delivery leg", () => {
	it("asks for identity rather than sending nothing", async () => {
		const edge = await startPeer(() => ({ status: 200, body: "body", headers: JSON_TYPE }));
		await deliveryAt(`${edge.url}/x`, {}, { ca: edge.ca });
		expect(edge.requests(), "the fetch reached the edge once").toHaveLength(1);
		expect(edge.requests()[0]?.headers.get("accept-encoding")).toBe("identity");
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
