// The delivery leg's own failure classes, against a live edge (harness/peernet.ts). The
// classifications they share with the other legs are in client-failure-classes.test.ts.

import { randomBytes } from "node:crypto";

import { describe, expect, it } from "vitest";

import { ForaCallError } from "../client/errors.ts";
import { deliveryAt } from "./harness/client.ts";
import { servePeer } from "./harness/peernet.ts";

describe("the DELIVERY leg's own failures", () => {
	// The answer arrives and then goes wrong under the read — the deadline fires mid-body,
	// or the connection resets. Both raise the dialing library's own error, and this leg
	// used to have no catch, so it escaped past every caller branching on the contract this
	// package states. Measured before the fix: a bare DOMException.
	it("classify a mid-body deadline instead of raising the dialer's own error", async () => {
		const body = randomBytes(8 << 20);
		const edge = await servePeer((_req, res) => {
			res.writeHead(200, {
				"content-type": "text/plain",
				"content-length": String(body.length),
			});
			// Headers and a first chunk, then nothing: the read is still open when the
			// client's own deadline fires.
			res.write(body.subarray(0, 1024));
		});

		const fetched = deliveryAt(`${edge.url}/x`, { timeoutMs: 400, maxBytes: 64 << 20 }, { ca: edge.ca });
		const failure = await fetched.catch((e: unknown) => e);
		expect(edge.paths(), "the fetch never reached the edge").toEqual(["/x"]);

		expect(
			failure,
			"the dialer's own error escaped a verb that promises ForaCallError and nothing else",
		).toBeInstanceOf(ForaCallError);
		expect((failure as ForaCallError).kind).toBe("unreachable");
		// The refusal reaches a log, and a delivery URL's query is the credential.
		expect(String((failure as ForaCallError).cause ?? "")).not.toContain(edge.host);
	}, 20000);
});

describe("a redirect on the DELIVERY leg", () => {
	// The RPC leg was fixed and this one was not, in both ports. Worse than a wrong class:
	// the refusal reader ran first and promoted a token out of the redirect body, so a 302
	// carrying {"reason":"moved"} surfaced as though the edge had named a typed refusal.
	it("is unreachable, and no token is promoted out of its body", async () => {
		const edge = await servePeer((_req, res) => {
			res.writeHead(302, {
				location: "https://elsewhere.test/x",
				"content-type": "application/json",
			});
			res.end('{"reason":"moved"}');
		});

		const failure = (await deliveryAt(`${edge.url}/x`, {}, { ca: edge.ca }).catch((e: unknown) => e)) as ForaCallError;
		expect(edge.paths(), "the fetch never reached the edge").toEqual(["/x"]);

		expect(failure).toBeInstanceOf(ForaCallError);
		expect(failure.kind).toBe("unreachable");
		expect(failure.reason, "a token was promoted out of a redirect body").toBeUndefined();
	}, 20000);
});
