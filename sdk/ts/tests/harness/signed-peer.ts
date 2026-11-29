// A peer behind a client's injected send that runs the SDK's server-side verifier on every request.

import type { ClientOptions, UnaryRequest, UnaryResponse, UnarySend } from "../../client/index.ts";
import {
	type RequestKeyResolver,
	type VerifyRequestHeaders,
	type VerifyVerdict,
	verifyRequestServer,
} from "../../core/verify-request.ts";
import { genSigner } from "./keys.ts";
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

/** A peer that resolves `keyid` to `pub`, verifies, then answers with `answer`; a request
 * that fails verification gets the 401 envelope an Exchange sends. */
export function signedPeer(
	keyid: string,
	pub: Uint8Array<ArrayBuffer>,
	answer: (req: UnaryRequest) => UnaryResponse = () => ({
		status: 200,
		body: JSON.stringify({ ver: "1.0", exchange: "exchange.test" }),
	}),
): SignedPeer {
	const seen: Received[] = [];
	const resolver = keyidResolver({ [keyid]: pub });
	const send: UnarySend = async (req) => {
		const verdict = await serverVerdict(req, resolver);
		seen.push({ request: req, valid: verdict.valid, body: new TextDecoder().decode(req.body) });
		if (!verdict.valid) {
			return {
				status: 401,
				body: JSON.stringify({ code: "unauthenticated", message: verdict.reason ?? "signature" }),
			};
		}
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

/** A fresh genSigner key, a signedPeer that verifies it and answers with `answer`, and the
 * client options that sign as that key. */
export async function agentPeer(
	answer?: (req: UnaryRequest) => UnaryResponse,
): Promise<{ peer: SignedPeer; signing: Required<Pick<ClientOptions, "signer" | "signatureAgent">> }> {
	const { privKey, pub, keyid, signatureAgent } = await genSigner();
	return { peer: signedPeer(keyid, pub, answer), signing: { signer: { privKey, keyid }, signatureAgent } };
}
