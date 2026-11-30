// Delivery URLs are checked by the delivery edge, not by the agent's client.
//
// The edge verifies the URL signature and, where it can, the agent binding against the
// proof of possession the agent presents. An edge that cannot check the binding
// (CloudFront with its pre-arranged RSA key pair) checks its own signature and treats the
// URL as a bearer token. So execute and BrokerClient.execute return every URL exactly as
// the Exchange issued it, even one this client could not read, and fetch dials a URL as
// given with the proof attached. By the time the answer arrives the Exchange has charged,
// and refusing it locally would lose the purchase answer.
//
// The purchase verbs run through the injected send, as the other execute tests do; fetch
// dials a real loopback server.
import { describe, expect, it } from "vitest";

import { createBrokerClient, createClient } from "../client/index.ts";
import { AGENT_KEY_HEADER } from "../src/pop.ts";
import { signEd25519SignedUrl } from "../src/signurl.ts";
import { ProtocolVersion } from "../src/wire.ts";
import {
	BROKER_URL,
	EXCHANGE_A,
	EXCHANGE_B,
	EXCHANGE_HOST,
	EXCHANGE_URL,
	offerAt,
	signingClient,
} from "./harness/client.ts";
import { ed25519Identity } from "./harness/keys.ts";
import { listenAnswering } from "./harness/loopback.ts";
import { isolateSsrfEnv, withLoopback } from "./harness/ssrf-env.ts";

isolateSsrfEnv();

const CLOUDFRONT_QUERY = "?Expires=4102444800&Signature=c2lnbmF0dXJl&Key-Pair-Id=K2JCJMDEHXQW5F";
/** A CloudFront RSA signed URL: no kid, no agent_id, a signature no Ed25519 check reads. */
const CLOUDFRONT_URL = `https://d111111abcdef8.cloudfront.net/content/asset-2${CLOUDFRONT_QUERY}`;

/** Signed by a key no directory publishes, bound to another agent, already expired. */
async function unverifiableURL(): Promise<string> {
	return signEd25519SignedUrl(
		"https://edge.example/content/asset-1",
		{ kid: "unknown-key", agentId: "someone-else", expUnix: 1 },
		(await ed25519Identity()).keyPair.privateKey,
	);
}

function items(urls: string[]) {
	return urls.map((url, i) => ({
		offer_id: `offer-${i}`,
		transaction_id: `tx-${i}`,
		retrieval_endpoint: url,
	}));
}

describe("a purchase returns every delivery URL as issued", () => {
	it("Client.execute", async () => {
		const urls = [await unverifiableURL(), CLOUDFRONT_URL];
		const answer = { ver: ProtocolVersion, agent_identity_hash: "agent-thumbprint", items: items(urls) };
		const { options, seen } = await signingClient(answer);
		const client = createClient(EXCHANGE_URL, options);
		const offers = [
			(await offerAt("offer-0", EXCHANGE_HOST)).verified,
			(await offerAt("offer-1", EXCHANGE_HOST)).verified,
		];

		const result = await client.execute(offers);

		expect(result.items?.map((i) => i.retrieval_endpoint)).toEqual(urls);
		// One round trip, the purchase: no key directory is read.
		expect(seen).toHaveLength(1);
	});

	it("BrokerClient.execute", async () => {
		const urls = [await unverifiableURL(), CLOUDFRONT_URL];
		const answer = {
			ver: ProtocolVersion,
			items: items(urls),
			exchanges: [
				{ exchange: EXCHANGE_A, offer_ids: ["offer-0"] },
				{ exchange: EXCHANGE_B, offer_ids: ["offer-1"] },
			],
		};
		const { options, seen } = await signingClient(answer);
		const client = createBrokerClient(BROKER_URL, options);
		const offers = [(await offerAt("offer-0", EXCHANGE_A)).verified, (await offerAt("offer-1", EXCHANGE_B)).verified];

		const result = await client.execute(offers);

		expect(result.items?.map((i) => i.retrieval_endpoint)).toEqual(urls);
		expect(seen).toHaveLength(1);
	});
});

describe("fetch dials the URL as given with the agent's proof", () => {
	it("sends a CloudFront URL to the edge, proof attached", async () => {
		const { url, seen, stop } = await listenAnswering(200, "body", { "content-type": "text/plain" });
		try {
			await withLoopback(async () => {
				const client = createClient(EXCHANGE_URL, (await signingClient()).options);
				const content = await client.fetch(`${url}/content/asset-2${CLOUDFRONT_QUERY}`);
				expect(new TextDecoder().decode(content.body)).toBe("body");
				expect(seen.at(-1)?.url).toBe(`/content/asset-2${CLOUDFRONT_QUERY}`);
				expect(seen.at(-1)?.headers[AGENT_KEY_HEADER]).toBeTruthy();
				expect(seen.at(-1)?.headers.signature).toBeTruthy();
			});
		} finally {
			await stop();
		}
	});
});
