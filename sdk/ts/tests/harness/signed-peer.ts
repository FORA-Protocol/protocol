// A peer behind a client's injected send that runs the SDK's server-side verifier on every request.

import type { UnaryRequest } from "../../client/index.ts";
import {
	type RequestKeyResolver,
	type VerifyRequestHeaders,
	type VerifyVerdict,
	verifyRequestServer,
} from "../../core/verify-request.ts";
import { memoryReplayStore } from "./requests.ts";

/** The SDK's server-side verdict on a request the client sent: POST, its header names
 * lowercased, keys from `resolve`, at the wall clock. */
export async function serverVerdict(
	req: Pick<UnaryRequest, "url" | "body" | "headers">,
	resolve: RequestKeyResolver,
): Promise<VerifyVerdict> {
	const headers: Record<string, string> = {};
	for (const [k, v] of Object.entries(req.headers)) headers[k.toLowerCase()] = v;
	return verifyRequestServer({
		method: "POST",
		url: req.url,
		body: req.body,
		headers: headers as VerifyRequestHeaders,
		resolve,
		replayStore: memoryReplayStore(),
		now: () => Math.floor(Date.now() / 1000),
	});
}

/** The 401 envelope an Exchange answers a request that did not verify with: `reason`, or
 * "signature" when it names none, as its message, and `members` beside it. */
export function unauthenticated(reason?: string, members: Record<string, unknown> = {}): Record<string, unknown> {
	return { code: "unauthenticated", message: reason || "signature", ...members };
}
