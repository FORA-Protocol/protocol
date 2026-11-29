// The client's trust parameter, against a live test-CA peer (tests/peernet.ts).
//
// ClientOptions.ca names the roots every leg the client builds trusts, in place of Node's
// default store. These are the legs resolve() builds, each driven through a verb:
//
// - the home send (createUnarySend, unguarded): discover, to the configured base URL;
// - the guarded send (createUnarySend, guarded): reportUsage, to the endpoint the
//   offer's Exchange advertises;
// - the default registration-requirements reader (createWellKnownRequirementsReader):
//   register, which reads the Exchange's manifest before it sends anything;
// - the delivery dispatcher (dialAgent, guarded, built once per client when `ca` is set):
//   fetch, to a signed delivery URL.
//
// Each leg refuses the peer without `ca` (the certificate check fails, and no request
// arrives) and reaches it with `ca` set to the run's test CA. The endpoint resolver is
// injected: the client builds none of its own.

import { expect } from "vitest";

import { type ClientOptions, createClient } from "../client/index.ts";
import { describeTrustLegs, PEER_NAME, type Peer, type PeerAnswer, type PeerHit } from "./peernet.ts";
import { MANIFEST_PATH, manifestJson } from "./resolvers-harness.ts";

const JSON_TYPE = { "content-type": "application/json" };
const REQUESTER = { id: "agent-1", domain: "agent.example", type: "REQUESTER_TYPE_AGENT" };

const agent = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;

/** A client of the peer: signing as the agent, routing an offer's Exchange to the peer,
 * and trusting `ca` when it is set. */
function client(peer: Peer, ca: string | undefined) {
	const options: ClientOptions = {
		requester: REQUESTER,
		signer: { privKey: agent.privateKey, keyid: "agent-key" },
		agentPublicKey: agent.publicKey,
		signatureAgent: "https://agent.example",
		endpointResolver: { resolveEndpoint: async () => peer.url },
		...(ca === undefined ? {} : { ca }),
	};
	return createClient(peer.url, options);
}

/** A Connect unary answer of `message`, served for an RPC. */
const rpc = (message: Record<string, unknown>): PeerAnswer => ({
	status: 200,
	body: JSON.stringify({ ver: "1.0", ...message }),
	headers: JSON_TYPE,
});

describeTrustLegs([
	{
		name: "the home send",
		path: "/fora.v1.ExchangeService/DiscoverResources",
		answer: () => rpc({ exchange: PEER_NAME }),
		run: (peer, ca) => client(peer, ca).discover({ exchange: PEER_NAME, uris: ["https://site.example/a"] }),
		accepted: (value) => expect(value).toMatchObject({ exchange: PEER_NAME, groups: [] }),
	},
	{
		name: "the guarded send",
		path: "/fora.v1.ExchangeService/ReportUsage",
		answer: () => rpc({ report_id: "r-1" }),
		run: (peer, ca) => client(peer, ca).reportUsage({ exchange: peer.host, transaction_id: "t-1" }),
		accepted: (value) => expect(value).toMatchObject({ report_id: "r-1" }),
	},
	{
		name: "the default registration-requirements reader",
		// It takes the Exchange as a bare domain, with no port, so it dials only 443.
		port: 443,
		path: MANIFEST_PATH,
		answer: (peer: Peer, hit: PeerHit) =>
			hit.path === MANIFEST_PATH
				? { status: 200, body: manifestJson(peer.url), headers: JSON_TYPE }
				: rpc({ billing_ref: "acct-1" }),
		run: (peer, ca) => client(peer, ca).register({ exchange: PEER_NAME }),
		accepted: (value) => expect(value).toMatchObject({ billing_ref: "acct-1" }),
	},
	{
		name: "the delivery fetch",
		path: "/content/a",
		answer: () => ({ status: 200, body: "delivered", headers: { "content-type": "text/plain" } }),
		run: (peer, ca) => client(peer, ca).fetch(`${peer.url}/content/a`),
		accepted: (value) => expect(new TextDecoder().decode((value as { body: Uint8Array }).body)).toBe("delivered"),
	},
]);
