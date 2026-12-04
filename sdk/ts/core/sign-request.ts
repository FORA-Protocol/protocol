// sdk/ts outbound RFC 9421 request signer under the Web Bot Auth profile — the TS
// sibling of Go helpers.SignRequest / AppendSignature and Python httpsig.sign_request /
// append_signature. It signs byte-identical to the shared Go oracle, so a request signed
// in TS verifies unchanged at any Go/Python broker or exchange.
//
// A FORA RPC signature covers @method, @target-uri, content-digest, authorization and
// its own Signature-Agent member, "signature-agent";key="<label>", whose value
// <label>="<origin>" names the key directory a verifier resolves the keyid in. Its
// parameters are created, expires, keyid, alg, nonce (when set) and
// tag="web-bot-auth", in that order. authorization is ALWAYS bound — an empty string
// still renders, with the trailing space, so a later token injection cannot ride under
// the signature.
//
// This module also holds the one signature-base builder the request signer, the
// request verifiers and the key-directory response signatures share
// (buildSignatureBase), so sign and verify reconstruct the same bytes by construction.
//
// created/expires are INJECTED unix seconds (L1-pure, no wall clock). Values pass
// through verbatim: the caller supplies an absolute @target-uri; the signer never
// normalizes it.

import {
	buildSignatureBase,
	checkSignOptions,
	contentDigest,
	ed25519Sign,
	headerLookup,
	requestComponentValue,
	rpcCovered,
	rpcParams,
	type SignedRequest,
	type SignRequestOptions,
	signatureInputInner,
} from "./sign-parts.ts";
import { signatureAgentMember } from "./wba.ts";

export type { PriorSignatures } from "./sign-append.ts";
export { appendSignature, coverEarlier } from "./sign-append.ts";
export type { RequestComponents, SignatureParams, SignedRequest, SignRequestOptions } from "./sign-parts.ts";
export {
	buildSignatureBase,
	ComponentUnavailable,
	contentDigest,
	requestComponentValue,
	signatureInputInner,
} from "./sign-parts.ts";

// The profile's public names that are defined in core/wba.ts, re-exported from this
// published module so a caller importing the signer reaches them.
export {
	acceptSignature,
	checkHttpsOrigin,
	MAX_SIGNATURE_LIFETIME,
	WebBotAuthError,
	type WebBotAuthErrorReason,
} from "./wba.ts";

/**
 * signRequest signs opts as a FORA RPC under the Web Bot Auth profile with privKey and
 * returns the Content-Digest, Signature-Agent, Signature-Input and Signature header
 * values plus the exact signature base. Signature-Agent is the one-member dictionary
 * <label>="<origin>", replacing any value the request carried. The Signature is
 * `<label>=:<STANDARD-base64(sig)>:` (NOT b64url — do not unify with the thumbprint
 * encoding); Signature-Input is `<label>=` + the inner the base carries. Throws
 * WebBotAuthError, before signing anything, for what no profile signature carries.
 */
export async function signRequest(privKey: CryptoKey, opts: SignRequestOptions): Promise<SignedRequest> {
	const label = opts.label ?? "sig1";
	checkSignOptions(opts, label);
	const digestHeader = await contentDigest(opts.body);
	const signatureAgent = signatureAgentMember(label, opts.signatureAgent);
	const covered = rpcCovered(label);
	const inner = signatureInputInner(rpcParams(opts, covered));
	const base = buildSignatureBase(
		covered,
		requestComponentValue({
			method: opts.method,
			url: opts.url,
			header: headerLookup({
				"content-digest": digestHeader,
				authorization: opts.authorization,
				"signature-agent": signatureAgent,
			}),
		}),
		inner,
	);
	return {
		contentDigest: digestHeader,
		signatureInput: `${label}=${inner}`,
		signature: `${label}=:${await ed25519Sign(privKey, base)}:`,
		signatureBase: base,
		authorization: opts.authorization,
		signatureAgent,
	};
}
