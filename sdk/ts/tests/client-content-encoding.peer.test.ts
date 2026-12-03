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
import { type Peer, servePeer } from "./harness/peernet.ts";

/** An edge that answers `body` with `headers`, and records what the client negotiated. */
async function serving(body: Buffer, headers: Record<string, string>): Promise<[Peer, () => string | undefined]> {
	let negotiated: string | undefined;
	const edge = await servePeer((req, res) => {
		negotiated = req.headers["accept-encoding"];
		res.writeHead(200, { "content-type": "application/json", ...headers });
		res.end(body);
	});
	return [edge, () => negotiated];
}

describe("content coding on the delivery leg", () => {
	it("asks for identity rather than sending nothing", async () => {
		const [edge, negotiated] = await serving(Buffer.from("body"), {});
		await deliveryAt(`${edge.url}/x`, {}, { ca: edge.ca });
		expect(negotiated()).toBe("identity");
	});

	it("refuses a coding it did not negotiate", async () => {
		const bomb = gzipSync(Buffer.alloc(64 * 1024 * 1024, 0x41));
		const [edge] = await serving(bomb, { "content-encoding": "gzip" });
		expectCodingRefused(await deliveryAt(`${edge.url}/x`, {}, { ca: edge.ca }).catch((e: unknown) => e));
	});
});
