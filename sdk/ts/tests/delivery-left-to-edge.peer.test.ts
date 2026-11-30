// fetch dials a delivery URL as given, with the agent's proof attached: the edge decides,
// not the agent's client. The edge here is a live peer (tests/peernet.ts), which the client
// reaches through its own guarded delivery dispatcher, trusting the run's test CA through
// `ca`. Why the client leaves the URL to the edge is in delivery-left-to-edge.test.ts.

import type { IncomingHttpHeaders } from "node:http";

import { describe, expect, it } from "vitest";

import { createClient } from "../client/index.ts";
import { agentKeys, servePeer } from "./peernet.ts";

/** The query of a CloudFront RSA signed URL: no kid, no agent_id, a signature no Ed25519
 * check reads. */
const CLOUDFRONT_QUERY = "?Expires=4102444800&Signature=c2lnbmF0dXJl&Key-Pair-Id=K2JCJMDEHXQW5F";

describe("fetch dials the URL as given with the agent's proof", () => {
	it("sends a CloudFront URL to the edge, proof attached", async () => {
		const seen: { url?: string | undefined; headers?: IncomingHttpHeaders } = {};
		const edge = await servePeer((req, res) => {
			seen.url = req.url;
			seen.headers = req.headers;
			res.writeHead(200, { "content-type": "text/plain" });
			res.end("body");
		});
		const keys = await agentKeys();
		const client = createClient("https://exchange.test", {
			signer: { privKey: keys.privateKey, keyid: "agent.v1" },
			agentPublicKey: keys.publicKey,
			signatureAgent: "https://agent.test",
			ca: edge.ca,
		});
		const content = await client.fetch(`${edge.url}/content/asset-2${CLOUDFRONT_QUERY}`);
		expect(new TextDecoder().decode(content.body)).toBe("body");
		expect(seen.url).toBe(`/content/asset-2${CLOUDFRONT_QUERY}`);
		expect(seen.headers?.["x-fora-agent-key"]).toBeTruthy();
		expect(seen.headers?.signature).toBeTruthy();
	});
});
