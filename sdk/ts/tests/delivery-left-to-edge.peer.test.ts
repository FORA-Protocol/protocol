// fetch dials a delivery URL as given, with the agent's proof attached: the edge decides,
// not the agent's client. The edge here is a live peer (harness/peernet.ts), which the client
// reaches through its own guarded delivery dispatcher, trusting the run's test CA through
// `ca`. Why the client leaves the URL to the edge is in delivery-left-to-edge.test.ts.

import { describe, expect, it } from "vitest";

import { agentClient } from "./harness/client.ts";
import { startPeer } from "./harness/peernet.ts";

/** The query of a CloudFront RSA signed URL: no kid, no agent_id, a signature no Ed25519
 * check reads. */
const CLOUDFRONT_QUERY = "?Expires=4102444800&Signature=c2lnbmF0dXJl&Key-Pair-Id=K2JCJMDEHXQW5F";

describe("fetch dials the URL as given with the agent's proof", () => {
	it("sends a CloudFront URL to the edge, proof attached", async () => {
		const edge = await startPeer(() => ({ status: 200, body: "body", headers: { "content-type": "text/plain" } }));
		const { client } = await agentClient({ ca: edge.ca });
		const url = `${edge.url}/content/asset-2${CLOUDFRONT_QUERY}`;
		const content = await client.fetch(url);
		expect(new TextDecoder().decode(content.body)).toBe("body");
		expect(edge.requests(), "the fetch reached the edge once").toHaveLength(1);
		const [request] = edge.requests();
		expect(request?.url).toBe(url);
		expect(request?.headers.get("x-fora-agent-key")).toBeTruthy();
		expect(request?.headers.get("signature")).toBeTruthy();
	});
});
