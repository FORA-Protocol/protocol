// The client tier refuses a scheme it will not dial — the gate the SSRF connector cannot
// make, because by the time a connector runs the URL is already a host and a port.
//
// Go states the same rule in peerleg.RequireHTTPS, which resolvers.NewGuardedTransport
// composes, and Python in resolvers._http._SchemeGuardTransport, both wrapping the
// transport so it holds for whatever base a caller injected. TypeScript dials undici
// directly on these two legs, so it needs the gate stated at the dial.
//
// The RPC leg is gated only when guarded. That mirrors Go: the configured home Exchange
// gets a plain transport, the offer-derived leg gets NewGuardedTransport. The delivery leg
// is always guarded — its host is always named by another party.
import { describe, expect, it } from "vitest";

import { fetchContent } from "../client/content.ts";
import type { ForaCallError } from "../client/errors.ts";
import { createUnarySend } from "../client/send.ts";
import type { UnaryRequest } from "../client/transport.ts";
import { refusalReason } from "../src/refusal.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { AGENT, agentClient, callError, deliveryAt, discoverAt, recordingClient } from "./harness/client.ts";
import { listenJson, recordingDispatcher } from "./harness/loopback.ts";
import { UNUSED_CA } from "./harness/trust-legs.ts";

const RPC_PATH = "/fora.v1.ExchangeService/DiscoverResources";

function unaryRequest(url: string): UnaryRequest {
	return {
		url,
		op: "discover",
		signal: new AbortController().signal,
		// The header a plaintext dial would put on the wire.
		headers: { "content-type": "application/json", signature: "sig1=:AAAA:" },
		body: new TextEncoder().encode("{}"),
		maxBytes: 1 << 20,
	};
}

/**
 * Run something that must be refused, and assert the refusal is TYPED before handing it
 * back for the caller-specific checks.
 *
 * `.rejects.toThrow(/scheme/i)` is satisfied by any Error, which is how a refusal that had
 * stopped being a ForaCallError passed this file unchanged, so each case also reads the
 * refusal's token rather than its wording. Every verb throws ForaCallError
 * and nothing else; a test for a security refusal has to hold that, not just the wording.
 */
async function refusalOf(run: () => Promise<unknown>): Promise<ForaCallError> {
	const failure = await callError(run());
	expect(failure.kind).toBe("unreachable");
	return failure;
}

describe("the guarded RPC leg refuses plaintext", () => {
	// Driven through unaryCall, which is where the gate lives. It sits ABOVE the send on
	// purpose: `send` is an injectable option, so a gate inside the default dial would
	// leave with it — see the injected-send case below.

	it("does not dial http, and nothing reaches the listener", async () => {
		const { server, url, stop } = await listenJson();
		let hits = 0;
		server.on("request", () => {
			hits += 1;
		});
		const failure = await refusalOf(() => discoverAt(url, { guarded: true }));
		expect(refusalReason(failure)).toBe("scheme_refused");
		expect(hits, "a signed request reached the listener over plaintext").toBe(0);
		await stop();
	});

	it("refuses a scheme that is not http at all", async () => {
		const failure = await refusalOf(() => discoverAt("ftp://example.test", { guarded: true }));
		expect(refusalReason(failure)).toBe("scheme_refused");
	});

	// The finding this arrangement closes: guardedSend is a documented option, and while
	// the gate lived inside createUnarySend, supplying one removed it. A signed usage
	// report reached http://issuer.test.
	it("and an injected send cannot reach a plaintext endpoint either", async () => {
		const { client, routed } = recordingClient({ ver: ProtocolVersion, report_id: "r" }, 200, {
			endpointResolver: { resolveEndpoint: async (h: string) => `http://${h}` },
		});
		const failure = await refusalOf(() => client.reportUsage({ exchange: "issuer.test", transaction_id: "t-1" }));
		expect(refusalReason(failure)).toBe("scheme_refused");
		expect(routed, "the injected send was reached over plaintext").toEqual([]);
	});

	it("but the configured home Exchange keeps its plain transport, as in Go", async () => {
		const { url, stop } = await listenJson();
		const response = await createUnarySend({ guarded: false })(unaryRequest(`${url}${RPC_PATH}`));
		expect(response.status).toBe(200);
		await stop();
	});
});

// The other half of the injected-send case: over https the injected send is the transport,
// used as given.
describe("the guarded RPC leg over https", () => {
	it("dials an https endpoint through the injected send", async () => {
		const { client, routed } = recordingClient({ ver: ProtocolVersion, report_id: "r" }, 200, {
			endpointResolver: { resolveEndpoint: async (h: string) => `https://${h}` },
		});
		await client.reportUsage({ exchange: "issuer.test", transaction_id: "t-1" });
		expect(routed.map((req) => req.url)).toEqual(["https://issuer.test/fora.v1.ExchangeService/ReportUsage"]);
	});
});

describe("the delivery leg refuses plaintext", () => {
	it("refuses before a proof is minted, so custody is never called", async () => {
		let minted = 0;
		const watched = {
			// A key pair whose use would be observable: reaching it means the URL was
			// accepted as dialable first, which is the order the code documents.
			get privateKey() {
				minted += 1;
				return undefined as never;
			},
		};
		await refusalOf(() =>
			fetchContent("http://edge.test/a?token=live-credential", {
				keyPair: watched as never,
				signatureAgent: AGENT.directory,
			}),
		);
		expect(minted, "a proof was minted for a URL that was never dialable").toBe(0);
	});

	// The client's own delivery fetch states the same gate: a plaintext delivery URL is
	// refused before anything is dialed, whatever the client was built with.
	it("and the client's own fetch refuses it the same way", async () => {
		const { client } = await agentClient();
		const failure = await refusalOf(() => client.fetch("http://edge.test/a?token=live-credential"));
		expect(refusalReason(failure)).toBe("scheme_refused");
	});

	// A dispatcher the caller supplies is used as given, and the https check still runs
	// before it: the dispatcher decides how a request is dialed, never whether a proof of
	// possession may travel over plaintext.
	it("and a supplied contentDispatcher is never handed a plaintext URL", async () => {
		const { dispatcher, urls } = recordingDispatcher("http://edge.test", "licensed");
		const { client } = await agentClient({ contentDispatcher: dispatcher });
		const failure = await refusalOf(() => client.fetch("http://edge.test/a?token=live-credential"));
		expect(refusalReason(failure)).toBe("scheme_refused");
		expect(urls, "the supplied dispatcher was handed a plaintext URL").toEqual([]);
	});

	it("and does not echo the credential in its message", async () => {
		const err = await callError(deliveryAt("http://edge.test/a?token=live-credential"));
		expect(String(err.cause ?? "")).not.toContain("live-credential");
	});
});

// The other half of the supplied-dispatcher case: over https the supplied dispatcher is the
// transport, used as given.
describe("the delivery leg over https", () => {
	it("dials an https delivery URL through the supplied contentDispatcher", async () => {
		const { dispatcher, urls } = recordingDispatcher("https://edge.test", "licensed");
		const { client } = await agentClient({ contentDispatcher: dispatcher });
		const content = await client.fetch("https://edge.test/a?token=t");
		expect(urls).toEqual(["https://edge.test/a?token=t"]);
		expect(new TextDecoder().decode(content.body)).toBe("licensed");
	});

	// A supplied dispatcher wins over `ca`, which applies only to the dispatcher the client
	// builds. The delivery URL names a reserved address, so the client's own guarded
	// dispatcher would refuse it before any dial; the supplied one answers it. Nothing here
	// opens a socket either way.
	it("dials through the supplied contentDispatcher when ca is set too", async () => {
		const { dispatcher, urls } = recordingDispatcher("https://192.0.2.10", "licensed");
		const { client } = await agentClient({ ca: UNUSED_CA, contentDispatcher: dispatcher });
		const content = await client.fetch("https://192.0.2.10/a?token=t");
		expect(urls, "the supplied dispatcher was not the one dialled").toEqual(["https://192.0.2.10/a?token=t"]);
		expect(new TextDecoder().decode(content.body)).toBe("licensed");
	});
});
