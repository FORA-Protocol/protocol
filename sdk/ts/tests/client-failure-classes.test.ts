// Two classifications the three languages have to agree on, and one value shape.
//
// Each was a place one language answered differently for a reason nobody chose, and each
// changes what a caller does next: a verdict is final and a transport failure is worth
// retrying, so collapsing them either strands a usage report or retries a refusal forever.

import { describe } from "vitest";
import { decodeResponse } from "../client/transport.ts";
import { RefusalError, refusalReason } from "../src/refusal.ts";
import { Answer } from "./harness/answers.ts";
import { callError, thrownCallError } from "./harness/client.ts";
import { causedBy } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

describe("a redirect this client refused to follow", () => {
	// Every leg refuses redirects, so a 3xx reaching the decode means the server did not
	// answer the call rather than declining it — which is what all three failure
	// taxonomies already document a redirect as. connect-go maps these to CodeUnknown but
	// never sees one, because its transport follows them.
	for (const status of [301, 302, 303, 307, 308]) {
		test(`${status} is unreachable, not refused`, () => {
			expect(thrownCallError(() => decodeResponse("discover", { status, body: "" })).kind).toBe("unreachable");
		});
	}
});

describe("the DELIVERY leg's own failures", () => {
	// The answer arrives and then goes wrong under the read — the deadline fires mid-body,
	// or the connection resets. Both raise the dialing library's own error, and this leg
	// used to have no catch, so it escaped past every caller branching on the contract this
	// package states. Measured before the fix: a bare DOMException.
	test("classify a mid-body deadline instead of raising the dialer's own error", async ({ peer, client }) => {
		// Headers and a first chunk, then nothing: the read is still open when the
		// client's own deadline fires.
		peer.answer(
			Answer.stall(new Uint8Array(1024), { "content-type": "text/plain", "content-length": String(8 << 20) }),
		);
		const c = client(peer, { contentTimeoutMs: 400, maxContentBytes: 64 << 20 });

		// callError fails the test when the dialer's own error escapes a verb that promises
		// ForaCallError and nothing else.
		const failure = await callError(c.fetch(peer.urlFor("/x")));

		expect(failure.kind).toBe("unreachable");
		// The refusal reaches a log, and a delivery URL's query is the credential.
		expect(String(failure.cause ?? "")).not.toContain(peer.name);
		expect(String(failure.cause ?? "")).not.toContain(peer.address);
	}, 20000);
});

describe("a redirect on the DELIVERY leg", () => {
	// The RPC leg was fixed and this one was not, in both ports. Worse than a wrong class:
	// the refusal reader ran first and promoted a token out of the redirect body, so a 302
	// carrying {"reason":"moved"} surfaced as though the edge had named a typed refusal.
	test("is unreachable, and no token is promoted out of its body", async ({ peer, client }) => {
		peer.answer(
			Answer.bytes('{"reason":"moved"}', 302, {
				location: "https://elsewhere.test/x",
				"content-type": "application/json",
			}),
		);

		const failure = await callError(client(peer).fetch(peer.urlFor("/x")));

		expect(failure.kind).toBe("unreachable");
		expect(failure.reason, "a token was promoted out of a redirect body").toBeUndefined();
	}, 20000);
});

describe("a dial the guard refused", () => {
	// Its `reason` is empty, which is what the shared corpus records and what Go and Python
	// already answered: `reason` holds the PEER's own refusal token, and a dial the guard
	// refused reached no peer. This leg used to mint "ssrf_guard" here. The SDK's own
	// verdict is the RefusalError in the cause chain, address_refused, as in Go and Python.
	// It says the address check refused the dial, not why: a host that did not resolve, for
	// a moment or for good, carries it as a reserved address does.
	test("is unreachable with no peer token, carries address_refused, and does not echo the credential", async ({
		blocked,
		client,
		peer,
	}) => {
		// Loopback is what the address pin refuses; the scheme gate is satisfied by https.
		const failure = await callError(client(peer).fetch(`https://${blocked.host}/a?token=live-credential-value`));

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
