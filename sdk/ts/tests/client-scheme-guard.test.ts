// The client tier refuses a scheme it will not dial — the gate the SSRF connector cannot
// make, because by the time a connector runs the URL is already a host and a port.
//
// Go states the same rule in resolvers.NewGuardedTransport's schemeGuardRoundTripper and
// Python in resolvers._http._SchemeGuardTransport, both wrapping the transport so it holds
// for whatever base a caller injected. TypeScript dials undici directly on these two legs,
// so it needs the gate stated at the dial.
//
// The RPC leg is gated only when guarded. That mirrors Go: the configured home Exchange
// gets a plain transport, the offer-derived leg gets NewGuardedTransport. The delivery leg
// is always guarded — its host is always named by another party.
import { describe } from "vitest";
import type { ForaCallError } from "../client/errors.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { callError } from "./harness/client.ts";
import { expect, test } from "./harness/test.ts";

/**
 * Run something that must be refused, and assert the refusal is TYPED before handing it
 * back for the caller-specific checks.
 *
 * `.rejects.toThrow(/scheme/i)` is satisfied by any Error, which is how a refusal that had
 * stopped being a ForaCallError passed this file unchanged. Every verb throws ForaCallError
 * and nothing else; a test for a security refusal has to hold that, not just the wording.
 */
async function refusalOf(run: () => Promise<unknown>): Promise<ForaCallError> {
	const failure = await callError(run());
	expect(failure.kind).toBe("unreachable");
	return failure;
}

const RPC_PATH = "/fora.v1.ExchangeService/DiscoverResources";
const REPORTED = { ver: ProtocolVersion, report_id: "r" };

/** An endpoint resolver that sends every offer-derived call to `endpoint`. */
function endpointAt(endpoint: string) {
	return { resolveEndpoint: async () => endpoint };
}

describe("the guarded RPC leg refuses plaintext", () => {
	// Driven through reportUsage, the offer-derived leg: the scheme gate sits ABOVE the send
	// on purpose, because `guardedSend` is an injectable option and a gate inside the
	// default dial would leave with it — see the own-send case below.

	test("does not dial http, and nothing reaches the listener", async ({ peer, client }) => {
		peer.answer(Answer.json(REPORTED));
		const http = client(peer, { endpointResolver: endpointAt(`http://${peer.host}`) });
		const failure = await refusalOf(() => http.reportUsage({ exchange: peer.host, transaction_id: "t-1" }));
		expect(String(failure.cause ?? "")).toMatch(/scheme/i);
		expect(peer.connections, "a signed request reached the listener over plaintext").toBe(0);

		// The control: the same call to an https endpoint does reach the listener.
		const https = client(peer, { endpointResolver: endpointAt(peer.url) });
		await https.reportUsage({ exchange: peer.host, transaction_id: "t-1" });
		expect(peer.connections).toBeGreaterThan(0);
	});

	test("refuses a scheme that is not http at all", async ({ peer, client }) => {
		const ftp = client(peer, { endpointResolver: endpointAt(`ftp://${peer.host}`) });
		const failure = await refusalOf(() => ftp.reportUsage({ exchange: peer.host, transaction_id: "t-1" }));
		expect(String(failure.cause ?? "")).toMatch(/scheme/i);
	});

	// The finding this arrangement closes: guardedSend is a documented option, and while
	// the gate lived inside createUnarySend, supplying one removed it. A signed usage
	// report reached http://issuer.test.
	test("and an injected send cannot reach a plaintext endpoint either", async ({ peer, client, ownClient }) => {
		peer.answer(Answer.json(REPORTED));
		const own = ownClient(peer);
		const c = client(peer, { guardedSend: own.send, endpointResolver: endpointAt(`http://${peer.host}`) });
		const failure = await refusalOf(() => c.reportUsage({ exchange: peer.host, transaction_id: "t-1" }));
		expect(String(failure.cause ?? "")).toMatch(/scheme/i);
		expect(peer.requests, "the injected send was reached over plaintext").toEqual([]);
	});

	test("but the configured home Exchange keeps its plain transport, as in Go", async ({ peer, client }) => {
		peer.answer(Answer.json({ ver: ProtocolVersion, exchange: peer.host }));
		await client(peer).discover({ exchange: peer.host });
		expect(peer.only().path).toBe(RPC_PATH);
	});
});

describe("the delivery leg refuses plaintext", () => {
	test("refuses before a proof is minted, so custody is never called", async ({ peer, agent, client }) => {
		// A signer whose key cannot sign: a proof minted for the URL would fail as not_signable,
		// and refusalOf holds the class to unreachable, the refusal of a URL never dialable.
		const unusable = { privKey: agent.keys.public, keyid: agent.keyId };
		const c = client(peer, { signer: unusable });
		await refusalOf(() => c.fetch(`http://${peer.host}/a?token=live-credential`));
		expect(peer.requests).toEqual([]);
	});

	test("and does not echo the credential in its message", async ({ peer, client }) => {
		const err = await callError(client(peer).fetch(`http://${peer.host}/a?token=live-credential`));
		expect(String(err.cause ?? "")).not.toContain("live-credential");
	});
});
