// Two classifications the three languages have to agree on, and one value shape.
//
// Each was a place one language answered differently for a reason nobody chose, and each
// changes what a caller does next: a verdict is final and a transport failure is worth
// retrying, so collapsing them either strands a usage report or retries a refusal forever.
//
// The delivery leg's failures that need a live edge, a mid-body deadline and a redirect,
// are in client-failure-classes.peer.test.ts.

import { describe, expect, it } from "vitest";
import { decodeResponse } from "../client/transport.ts";
import { RefusalError, refusalReason } from "../src/refusal.ts";
import { callError, deliveryAt, thrownCallError } from "./harness/client.ts";
import { causedBy } from "./harness/loopback.ts";
import { isolateSsrfEnv } from "./harness/ssrf-env.ts";

isolateSsrfEnv();

describe("a redirect this client refused to follow", () => {
	// Every leg refuses redirects, so a 3xx reaching the decode means the server did not
	// answer the call rather than declining it — which is what all three failure
	// taxonomies already document a redirect as. connect-go maps these to CodeUnknown but
	// never sees one, because its transport follows them.
	for (const status of [301, 302, 303, 307, 308]) {
		it(`${status} is unreachable, not refused`, () => {
			expect(thrownCallError(() => decodeResponse("discover", { status, body: "" })).kind).toBe("unreachable");
		});
	}
});

describe("a dial the guard refused", () => {
	// Its `reason` is empty, which is what the shared corpus records and what Go and Python
	// already answered: `reason` holds the PEER's own refusal token, and a dial the guard
	// refused reached no peer. This leg used to mint "ssrf_guard" here. The SDK's own
	// verdict is the RefusalError in the cause chain, address_refused, as in Go and Python.
	// It says the address check refused the dial, not why: a host that did not resolve, for
	// a moment or for good, carries it as a reserved address does.
	it("is unreachable with no peer token, carries address_refused, and does not echo the credential", async () => {
		// Loopback is what the address pin refuses; the scheme gate is satisfied by https.
		const failure = await callError(deliveryAt("https://localhost/a?token=live-credential-value"));

		expect(failure.kind).toBe("unreachable");
		expect(failure.reason, "an SDK verdict was put in the field that carries the peer's token").toBeUndefined();
		expect(refusalReason(failure)).toBe("address_refused");
		// The positive control of the walk below: it reaches the RefusalError, the second link
		// from failure.cause.
		expect(
			causedBy(failure.cause, (e) => e instanceof RefusalError),
			"the walk stopped early",
		).toBeDefined();
		const echo = causedBy(failure.cause, (e) => e.message.includes("live-credential-value"));
		expect(echo?.message, "a link of the cause chain echoes the credential").toBeUndefined();
	});
});
