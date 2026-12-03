// A peer behind a client's injected send that runs the SDK's server-side verifier on every request.

import type { UnaryRequest, UnaryResponse, UnarySend } from "../../client/index.ts";
import {
	type RequestKeyResolver,
	type VerifyRequestHeaders,
	type VerifyVerdict,
	verifyRequestServer,
} from "../../core/verify-request.ts";
import { agentOptions, agentSigner, jsonAnswer, VERB_ANSWER } from "./client.ts";
import { keyidResolver } from "./requests.ts";

export interface Received {
	request: UnaryRequest;
	valid: boolean;
	body: string;
}

export interface SignedPeer {
	send: UnarySend;
	seen: Received[];
	/** Every keyid the peer's resolver was asked for. */
	keyidsAsked: string[];
	only(): Received;
}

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
		now: () => Math.floor(Date.now() / 1000),
	});
}

/** The 401 envelope an Exchange answers a request that did not verify with: `reason`, or
 * "signature" when it names none, as its message, and `members` beside it. */
export function unauthenticated(reason?: string, members: Record<string, unknown> = {}): Record<string, unknown> {
	return { code: "unauthenticated", message: reason || "signature", ...members };
}

/** A peer that resolves `keyid` to `pub`, verifies, then answers with `answer`; a request
 * that fails verification gets the unauthenticated envelope with the verdict's reason. */
export function signedPeer(
	keyid: string,
	pub: Uint8Array<ArrayBuffer>,
	answer: (req: UnaryRequest) => UnaryResponse = () => jsonAnswer(VERB_ANSWER),
): SignedPeer {
	const seen: Received[] = [];
	const resolver = keyidResolver({ [keyid]: pub });
	const send: UnarySend = async (req) => {
		const verdict = await serverVerdict(req, resolver);
		seen.push({ request: req, valid: verdict.valid, body: new TextDecoder().decode(req.body) });
		if (!verdict.valid) return jsonAnswer(unauthenticated(verdict.reason), 401);
		return answer(req);
	};
	return {
		send,
		seen,
		keyidsAsked: resolver.calls,
		only() {
			if (seen.length !== 1) throw new Error(`expected exactly one request, peer saw ${seen.length}`);
			return seen[0] as Received;
		},
	};
}

/** A fresh agentSigner, a signedPeer that verifies it and answers with `answer`, and the
 * client options that sign as it. */
export async function agentPeer(
	answer?: (req: UnaryRequest) => UnaryResponse,
): Promise<{ peer: SignedPeer; signing: ReturnType<typeof agentOptions> }> {
	const agent = await agentSigner();
	return { peer: signedPeer(agent.keyid, agent.pub, answer), signing: agentOptions(agent) };
}
