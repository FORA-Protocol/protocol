// Two classifications the three languages have to agree on, and one value shape.
//
// Each was a place one language answered differently for a reason nobody chose, and each
// changes what a caller does next: a verdict is final and a transport failure is worth
// retrying, so collapsing them either strands a usage report or retries a refusal forever.
//
// The delivery leg's failures that need a live edge, a mid-body deadline and a redirect,
// are in client-failure-classes.peer.test.ts.

import { describe, expect, it } from "vitest";
import { fetchContent } from "../client/content.ts";
import { ForaCallError } from "../client/errors.ts";
import { decodeResponse } from "../client/transport.ts";

describe("a redirect this client refused to follow", () => {
	// Every leg refuses redirects, so a 3xx reaching the decode means the server did not
	// answer the call rather than declining it — which is what all three failure
	// taxonomies already document a redirect as. connect-go maps these to CodeUnknown but
	// never sees one, because its transport follows them.
	for (const status of [301, 302, 303, 307, 308]) {
		it(`${status} is unreachable, not refused`, () => {
			let thrown: unknown;
			try {
				decodeResponse("discover", { status, body: "" });
			} catch (e) {
				thrown = e;
			}
			expect(thrown).toBeInstanceOf(ForaCallError);
			expect((thrown as ForaCallError).kind).toBe("unreachable");
		});
	}
});

describe("a dial the guard refused", () => {
	// It carries NO reason, which is what the shared corpus records and what Go and Python
	// already answered: `reason` holds the PEER's own refusal token, and a dial the guard
	// refused reached no peer. This leg used to mint "ssrf_guard" here.
	//
	// What that costs is worth stating where the assertion used to be: an address-pin
	// refusal is a verdict about where this URL points and will refuse identically forever,
	// while a momentary blip will not, and nothing in the failure now tells a caller which
	// it was. No SDK of the three distinguishes them, so the answer is the same everywhere
	// rather than better in one — telling them apart means adding a value to the shared
	// taxonomy, not a token in one language.
	it("is unreachable and carries no token, and still does not echo the credential", async () => {
		const keys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
		// Loopback is what the address pin refuses; the scheme gate is satisfied by https.
		const failure = (await fetchContent("https://localhost/a?token=live-credential-value", {
			keyPair: keys,
			signatureAgent: "https://agent.test",
		}).catch((e: unknown) => e)) as ForaCallError;

		expect(failure).toBeInstanceOf(ForaCallError);
		expect(failure.kind).toBe("unreachable");
		expect(failure.reason, "an SDK verdict was put in the field that carries the peer's token").toBeUndefined();
		expect(String(failure.cause ?? "")).not.toContain("live-credential-value");
	});
});
