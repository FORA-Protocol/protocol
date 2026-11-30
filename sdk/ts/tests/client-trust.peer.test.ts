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
// - the delivery fetch (guarded): fetch, to a signed delivery URL.
//
// Each leg refuses the peer without `ca` (the certificate check fails, and no request
// arrives) and reaches it with `ca` set to the run's test CA, as one certificate and as a
// list. The endpoint resolver is injected: the client builds none of its own.

import { expect } from "vitest";

import { type ClientOptions, createClient } from "../client/index.ts";
import type { TrustOptions } from "../resolvers/index.ts";
import { describeTrustLegs, JSON_TYPE, manifestAnswer, type Peer, type PeerAnswer, type PeerHit } from "./peernet.ts";
import { MANIFEST_PATH } from "./resolvers-harness.ts";

const REQUESTER = { id: "agent-1", domain: "agent.example", type: "REQUESTER_TYPE_AGENT" };

const agent = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;

/** A client of the peer: signing as the agent, routing an offer's Exchange to the peer,
 * and trusting what `trust` names. */
function client(peer: Peer, trust: TrustOptions) {
	const options: ClientOptions = {
		requester: REQUESTER,
		signer: { privKey: agent.privateKey, keyid: "agent-key" },
		agentPublicKey: agent.publicKey,
		signatureAgent: "https://agent.example",
		endpointResolver: { resolveEndpoint: async () => peer.url },
		...trust,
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
		answer: (peer) => rpc({ exchange: peer.name }),
		run: (peer, trust) => client(peer, trust).discover({ exchange: peer.name, uris: ["https://site.example/a"] }),
		accepted: (value, peer) => expect(value).toMatchObject({ exchange: peer.name, groups: [] }),
	},
	{
		name: "the guarded send",
		path: "/fora.v1.ExchangeService/ReportUsage",
		answer: () => rpc({ report_id: "r-1" }),
		run: (peer, trust) => client(peer, trust).reportUsage({ exchange: peer.host, transaction_id: "t-1" }),
		accepted: (value) => expect(value).toMatchObject({ report_id: "r-1" }),
	},
	{
		name: "the default registration-requirements reader",
		path: MANIFEST_PATH,
		answer: (peer: Peer, hit: PeerHit) =>
			hit.path === MANIFEST_PATH ? manifestAnswer(peer) : rpc({ billing_ref: "acct-1" }),
		run: (peer, trust) => client(peer, trust).register({ exchange: peer.host }),
		accepted: (value) => expect(value).toMatchObject({ billing_ref: "acct-1" }),
	},
	{
		name: "the delivery fetch",
		path: "/content/a",
		answer: () => ({ status: 200, body: "delivered", headers: { "content-type": "text/plain" } }),
		run: (peer, trust) => client(peer, trust).fetch(`${peer.url}/content/a`),
		accepted: (value) => expect(new TextDecoder().decode((value as { body: Uint8Array }).body)).toBe("delivered"),
	},
]);
