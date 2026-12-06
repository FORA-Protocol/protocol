// The client tier refuses a scheme it will not dial — the gate the SSRF connector cannot
// make, because by the time a connector runs the URL is already a host and a port.
//
// Go states the same rule in peerleg.RequireHTTPS, which resolvers.NewGuardedTransport
// composes, and Python in resolvers._http._SchemeGuardTransport, both wrapping the
// transport so it holds for whatever base a caller injected. TypeScript dials undici
// directly on these two legs, so it needs the gate stated at the dial.
//
// Every RPC leg is gated, the configured home Exchange's included: the address of a configured
// leg is the operator's, but a signature never goes out over plaintext. That mirrors Go, whose
// signed clients put the https check under the signer, on a transport the caller supplied or not.
// The delivery leg is always guarded as well — its host is always named by another party.
import { describe } from "vitest";
import type { ForaCallError } from "../client/errors.ts";
import type { AdminClient, BrokerClient, CatalogClient } from "../client/index.ts";
import { refusalReason } from "../src/refusal.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { callError } from "./harness/client.ts";
import { expect, test } from "./harness/test.ts";
import { UNUSED_CA } from "./harness/trust-legs.ts";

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
		expect(refusalReason(failure)).toBe("scheme_refused");
		expect(peer.connections, "a signed request reached the listener over plaintext").toBe(0);

		// The control: the same call to an https endpoint does reach the listener.
		const https = client(peer, { endpointResolver: endpointAt(peer.url) });
		await https.reportUsage({ exchange: peer.host, transaction_id: "t-1" });
		expect(peer.connections).toBeGreaterThan(0);
	});

	test("refuses a scheme that is not http at all", async ({ peer, client }) => {
		const ftp = client(peer, { endpointResolver: endpointAt(`ftp://${peer.host}`) });
		const failure = await refusalOf(() => ftp.reportUsage({ exchange: peer.host, transaction_id: "t-1" }));
		expect(refusalReason(failure)).toBe("scheme_refused");
	});

	// The finding this arrangement closes: guardedSend is a documented option, and while
	// the gate lived inside createUnarySend, supplying one removed it. A signed usage
	// report reached http://issuer.test.
	test("and an injected send cannot reach a plaintext endpoint either", async ({ peer, client, ownClient }) => {
		peer.answer(Answer.json(REPORTED));
		const own = ownClient(peer);
		const c = client(peer, { guardedSend: own.send, endpointResolver: endpointAt(`http://${peer.host}`) });
		const failure = await refusalOf(() => c.reportUsage({ exchange: peer.host, transaction_id: "t-1" }));
		expect(refusalReason(failure)).toBe("scheme_refused");
		expect(peer.requests, "the injected send was reached over plaintext").toEqual([]);
	});

	test("and the configured home Exchange keeps its plain transport for the address, as in Go", async ({
		peer,
		client,
	}) => {
		peer.answer(Answer.json({ ver: ProtocolVersion, exchange: peer.host }));
		await client(peer).discover({ exchange: peer.host });
		expect(peer.only().path).toBe(RPC_PATH);
	});
});

// The other half of the injected-send case: over https the injected send is the transport,
// used as given.
describe("the guarded RPC leg over https", () => {
	test("dials an https endpoint through the injected send", async ({ peer, client, ownClient }) => {
		peer.answer(Answer.json(REPORTED));
		// No `ca`: the client's own dial would refuse the peer's certificate, so a reply proves
		// the injected send, which trusts the peer, carried the request.
		const c = client(peer, {
			guardedSend: ownClient(peer).send,
			ca: undefined,
			endpointResolver: endpointAt(peer.url),
		});
		await c.reportUsage({ exchange: peer.host, transaction_id: "t-1" });
		expect(peer.only().path).toBe("/fora.v1.ExchangeService/ReportUsage");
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

	// The client's own delivery fetch states the same gate: a plaintext delivery URL is
	// refused before anything is dialed, whatever the client was built with.
	test("and the client's own fetch refuses it the same way", async ({ peer, client }) => {
		const failure = await refusalOf(() => client(peer).fetch(`http://${peer.host}/a?token=live-credential`));
		expect(refusalReason(failure)).toBe("scheme_refused");
		expect(peer.requests).toEqual([]);
	});

	// A dispatcher the caller supplies is used as given, and the https check still runs
	// before it: the dispatcher decides how a request is dialed, never whether a proof of
	// possession may travel over plaintext.
	test("and a supplied contentDispatcher is never handed a plaintext URL", async ({ peer, client, ownClient }) => {
		const own = ownClient(peer);
		const failure = await refusalOf(() =>
			client(peer, { contentDispatcher: own.dispatcher }).fetch(`http://${peer.host}/a?token=live-credential`),
		);
		expect(refusalReason(failure)).toBe("scheme_refused");
		expect(peer.connections, "the supplied dispatcher dialled a plaintext URL").toBe(0);
	});

	test("and does not echo the credential in its message", async ({ peer, client }) => {
		const err = await callError(client(peer).fetch(`http://${peer.host}/a?token=live-credential`));
		expect(String(err.cause ?? "")).not.toContain("live-credential");
	});
});

// The other half of the supplied-dispatcher case: over https the supplied dispatcher is the
// transport, used as given.
describe("the delivery leg over https", () => {
	test("dials an https delivery URL through the supplied contentDispatcher", async ({ peer, client, ownClient }) => {
		peer.answer(Answer.bytes("licensed", 200, { "content-type": "text/plain" }));
		// No `ca`: the client's own dispatcher would refuse the peer's certificate, so a
		// reply proves the supplied dispatcher, which trusts the peer, carried the request.
		const c = client(peer, { contentDispatcher: ownClient(peer).dispatcher, ca: undefined });
		const content = await c.fetch(peer.urlFor("/a?token=t"));
		expect(peer.only().target).toBe("/a?token=t");
		expect(new TextDecoder().decode(content.body)).toBe("licensed");
	});

	// A supplied dispatcher wins over `ca`, which applies only to the dispatcher the client
	// builds. This `ca` is a root no peer presents, so a dial through the client's own
	// dispatcher would fail the handshake; the supplied one trusts the peer and answers it.
	test("dials through the supplied contentDispatcher when ca is set too", async ({ peer, client, ownClient }) => {
		peer.answer(Answer.bytes("licensed", 200, { "content-type": "text/plain" }));
		const c = client(peer, { ca: UNUSED_CA, contentDispatcher: ownClient(peer).dispatcher });
		const content = await c.fetch(peer.urlFor("/a?token=t"));
		expect(peer.requests, "the supplied dispatcher was not the one dialled").toHaveLength(1);
		expect(new TextDecoder().decode(content.body)).toBe("licensed");
	});
});

// A signature never goes out over plaintext, whichever leg carries it. The home leg's ADDRESS is
// the operator's, but its scheme is not, so a base URL that names http is refused above the send, as
// the guarded leg's is: a supplied send is never handed a signed request for a plaintext address.
describe("the home leg refuses plaintext, on every face", () => {
	test("an agent client's call to an http base is refused before anything is signed or sent", async ({
		peer,
		client,
		ownClient,
	}) => {
		peer.answer(Answer.json({ ver: ProtocolVersion, exchange: peer.host }));
		const own = ownClient(peer);
		const http = client(peer, { send: own.send, base: `http://${peer.host}` });
		const failure = await refusalOf(() => http.discover({ exchange: peer.host }));
		expect(refusalReason(failure)).toBe("scheme_refused");
		expect(peer.requests, "a signed request reached the listener over plaintext").toEqual([]);
	});

	for (const role of ["broker", "catalog", "admin"] as const) {
		test(`the ${role} client's call to an http base is refused the same way`, async ({ peer, client, ownClient }) => {
			const own = ownClient(peer);
			const http = client(peer, { role, send: own.send, base: `http://${peer.host}` });
			const call = {
				broker: () => (http as BrokerClient).resolve({ uris: ["https://site.test/a"] }),
				catalog: () => (http as CatalogClient).refreshCatalog({ exchange: peer.host, tenant_id: "t" }),
				admin: () => (http as AdminClient).setTenantFeeRate({ rate: { tenant_id: "t", fee_rate_bps: 10 } }),
			}[role];
			const failure = await refusalOf(call);
			expect(refusalReason(failure)).toBe("scheme_refused");
			expect(peer.requests).toEqual([]);
		});
	}

	test("an https base reaches the listener: the control that the refusal is the scheme's", async ({ peer, client }) => {
		peer.answer(Answer.json({ ver: ProtocolVersion, exchange: peer.host }));
		await client(peer).discover({ exchange: peer.host });
		expect(peer.requests.length).toBeGreaterThan(0);
	});
});
