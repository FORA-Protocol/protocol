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
// The purchase verbs and fetch all run against a peer.
import { describe } from "vitest";
import { AGENT_KEY_HEADER } from "../src/pop.ts";
import { signEd25519SignedUrl } from "../src/signurl.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { offerFrom } from "./harness/exchange.ts";
import type { KeyPair } from "./harness/keys.ts";
import { expect, test } from "./harness/test.ts";

const CLOUDFRONT_QUERY = "?Expires=4102444800&Signature=c2lnbmF0dXJl&Key-Pair-Id=K2JCJMDEHXQW5F";
/** A CloudFront RSA signed URL: no kid, no agent_id, a signature no Ed25519 check reads. */
const CLOUDFRONT_URL = `https://d111111abcdef8.cloudfront.net/content/asset-2${CLOUDFRONT_QUERY}`;

/** Signed by a key no directory publishes, bound to another agent, already expired. */
async function unverifiableURL(edgeKey: KeyPair): Promise<string> {
	return signEd25519SignedUrl(
		"https://edge.example/content/asset-1",
		{ kid: "unknown-key", agentId: "someone-else", expUnix: 1 },
		edgeKey.private,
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
	test("Client.execute", async ({ exchange, client, keys }) => {
		const urls = [await unverifiableURL(await keys("edge")), CLOUDFRONT_URL];
		const answer = { ver: ProtocolVersion, agent_identity_hash: "agent-thumbprint", items: items(urls) };
		exchange.answer(Answer.json(answer));
		const offers = [(await exchange.offer("offer-0")).verified, (await exchange.offer("offer-1")).verified];

		const result = await client(exchange).execute(offers);

		expect(result.items?.map((i) => i.retrieval_endpoint)).toEqual(urls);
		// One round trip, the purchase: no key directory is read.
		expect(exchange.requests).toHaveLength(1);
	});

	test("BrokerClient.execute", async ({ peers, client, keys }) => {
		const [broker, exchangeA, exchangeB] = [
			await peers("broker"),
			await peers("exchange-a"),
			await peers("exchange-b"),
		];
		const urls = [await unverifiableURL(await keys("edge")), CLOUDFRONT_URL];
		const answer = {
			ver: ProtocolVersion,
			items: items(urls),
			exchanges: [
				{ exchange: exchangeA.host, offer_ids: ["offer-0"] },
				{ exchange: exchangeB.host, offer_ids: ["offer-1"] },
			],
		};
		broker.answer(Answer.json(answer));
		const offers = [(await offerFrom(exchangeA, "offer-0")).verified, (await offerFrom(exchangeB, "offer-1")).verified];

		const result = await client(broker, { role: "broker" }).execute(offers);

		expect(result.items?.map((i) => i.retrieval_endpoint)).toEqual(urls);
		expect(broker.requests).toHaveLength(1);
	});
});

describe("fetch dials the URL as given with the agent's proof", () => {
	test("sends a CloudFront URL to the edge, proof attached", async ({ peer, client }) => {
		peer.answer(Answer.bytes("body", 200, { "content-type": "text/plain" }));

		const content = await client(peer).fetch(peer.urlFor(`/content/asset-2${CLOUDFRONT_QUERY}`));

		expect(new TextDecoder().decode(content.body)).toBe("body");
		expect(peer.requests.at(-1)?.target).toBe(`/content/asset-2${CLOUDFRONT_QUERY}`);
		expect(peer.requests.at(-1)?.header(AGENT_KEY_HEADER)).toBeTruthy();
		expect(peer.requests.at(-1)?.header("signature")).toBeTruthy();
	});
});
