// The recording dispatcher the TypeScript suites supply where a face takes an undici
// Dispatcher. It is apart from recorders.ts, which the edge sandboxes bundle, because it
// needs undici, which does not resolve on an edge runtime.

import { type Dispatcher, MockAgent } from "undici";

/** An undici dispatcher that opens no socket: it records the URL of every GET it is handed
 * for `origin`, then answers it with a 200 carrying `body` as text/plain. Its network
 * connections are disabled, so a request for any other origin is refused unrecorded. */
export function recordingDispatcher(origin: string, body: string): { dispatcher: Dispatcher; urls: string[] } {
	const agent = new MockAgent();
	agent.disableNetConnect();
	const urls: string[] = [];
	agent
		.get(origin)
		.intercept({ path: () => true, method: "GET" })
		.reply((opts) => {
			urls.push(`${origin}${opts.path}`);
			return { statusCode: 200, data: body, responseOptions: { headers: { "content-type": "text/plain" } } };
		})
		.persist();
	return { dispatcher: agent, urls };
}
