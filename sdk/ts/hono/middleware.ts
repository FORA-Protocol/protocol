// sdk/ts/hono — the OPT-IN server/verify binding over sdk/ts/core, the natural
// adapter for an edge worker, which is a SERVER/VERIFIER. It is a thin Hono
// middleware that verifies an inbound RFC 9421 proof-of-possession at the HTTP
// seam (where the exact request exists) via the L1 verifyAgentBinding, and
// fail-closes: an unsigned/forged request never reaches the guarded handler. A
// refusal the agent can fix by signing differently — no signature, a missing or wrong
// tag, a covered set missing a required component, a Signature-Agent in a refused form
// or a member that is not an https origin — is answered 401
// with the Accept-Signature field naming what the proof must carry (WG-00 §5.3);
// every other refusal is answered 403.
//
// This binding depends one-directionally on core + L1; core NEVER imports Hono.
// Hono is a PEER dependency of this binding, not of the core. The middleware is
// framework-shaped (a (ctx, next) pair) but does not import Hono's runtime — it
// operates over the standard Fetch Request the Hono context exposes as ctx.req.raw
// and the standard Response it assigns to ctx.res, so it is testable without a
// running Hono app and stays byte-neutral to the web standard.

import { checkReplay, type ReplayStore, requireReplayStore } from "../core/replay.ts";
import { decodeBase64Url } from "../src/base64url.ts";
import { unixSeconds } from "../src/clock.ts";
import { ED25519_PUBLIC_KEY_BYTES } from "../src/ed25519-key.ts";
import { AGENT_KEY_HEADER, verifyAgentBinding } from "../src/pop.ts";
import { thumbprint } from "../src/thumbprint.ts";
import { AcceptSignatureHeader } from "../src/wire.ts";

/**
 * A minimal structural view of the Hono context the middleware touches: the raw
 * inbound Fetch Request and a Response slot the binding sets on deny. Declared
 * structurally (not imported from Hono) so the core-adjacent binding stays free of
 * a hard Hono runtime import while remaining drop-in for a real Hono `Context`.
 */
export interface ForaVerifyContext {
	req: { raw: Request };
	res: Response | undefined;
}

export type ForaVerifyNext = () => Promise<void> | void;

/** Options for the server-verify binding. The clock is
 * injected exactly as the core Verifier's is; the binding owns no state. The
 * delivery-proof path is self-verifying via the presented key, so no key resolver is
 * accepted — a resolver here would be dead weight the middleware never reads. */
export interface ForaVerifyOptions {
	now?: () => number;
	/** The nonce store the replay check runs over, keyed on the proof's keyid and signature
	 * and told to keep it until the proof expires. REQUIRED: a proof is a signature over a
	 * method and a URL alone, so one that was seen is otherwise repeatable for as long as its
	 * window is open. A stateless edge supplies an in-memory store per instance, or a shared
	 * one. */
	replayStore: ReplayStore;
}

/**
 * foraVerify builds the opt-in Hono server-verify middleware. On an inbound
 * request it verifies the Web Bot Auth delivery proof through the L1
 * verifyAgentBinding; on success it calls next() (the guarded handler runs); on failure
 * it sets a deny response and does NOT call next() (fail-closed). The deny is a 401
 * carrying Accept-Signature when the verdict carries one, a 403 otherwise.
 *
 * SCOPE LIMIT — presenter self-consistency only: the binding derives agentId
 * from the PRESENTED key (thumbprint), so the 3-way check collapses to "the
 * presenter signed with the key it presented". It does NOT anchor a URL-bound
 * agent_id. A consumer enforcing URL-bound delivery (e.g. an edge serving
 * signed URLs whose agent_id query param binds the fetcher) MUST call the L1
 * verifyAgentBinding directly with the URL's agent_id as the anchor — building
 * URL-bound verification on this middleware would silently accept any
 * self-consistent presenter.
 */
export function foraVerify(opts: ForaVerifyOptions): (ctx: ForaVerifyContext, next: ForaVerifyNext) => Promise<void> {
	requireReplayStore(opts.replayStore);
	return async (ctx, next) => {
		const refusal = await refusalOf(ctx.req.raw, opts);
		if (refusal !== undefined) {
			ctx.res = refusal;
			return;
		}
		await next();
	};
}

/** The response that refuses `req`, or undefined when its proof verifies and has not been seen. */
async function refusalOf(req: Request, opts: ForaVerifyOptions): Promise<Response | undefined> {
	// The presented key is the PoP authority; its thumbprint is the identity the
	// 3-way check anchors on (keyid == thumbprint(presented) == agent_id). Derive
	// agent_id from the presented key so a request that omits the URL param still
	// verifies self-consistently. A presented key that has no thumbprint, one of low
	// order, identifies no agent and is denied.
	const presentedRaw = req.headers.get(AGENT_KEY_HEADER);
	const presented = presentedRaw ? decodeBase64Url(presentedRaw) : undefined;
	if (!presented || presented.length !== ED25519_PUBLIC_KEY_BYTES) return deny();
	const agentId = await thumbprint(presented).catch(() => undefined);
	if (agentId === undefined) return deny();
	const result = await verifyAgentBinding({
		url: req.url,
		method: req.method,
		headers: req.headers,
		agentId,
		...(opts.now ? { now: opts.now } : {}),
	});
	if (!result.ok || result.proof === undefined) {
		return result.acceptSignature !== undefined ? challenge(result.acceptSignature) : deny();
	}
	const nowSec = unixSeconds(opts.now);
	return (await checkReplay(opts.replayStore, [result.proof], nowSec)) ? deny() : undefined;
}

function deny(): Response {
	return new Response("forbidden", { status: 403 });
}

// challenge answers a refusal the agent can fix by signing again: 401 with the
// components and form the proof must carry.
function challenge(acceptSignature: string): Response {
	return new Response("unauthorized", {
		status: 401,
		headers: { [AcceptSignatureHeader]: acceptSignature },
	});
}
