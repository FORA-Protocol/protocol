// A key directory's response may be signed once per key it lists, as WG-01 Appendix B.1
// RECOMMENDS. A FORA verifier does not check that signature: it uses every key the
// directory lists, signed or not, so signDirectoryResponse serves a party that registers
// its directory with a WBA verifier that wants one, and verifyDirectoryResponse checks one
// for a caller that asks. Each response signature covers "@authority";req, the authority
// the directory was fetched from, and content-digest, carries created, expires, keyid (the
// key's RFC 7638 thumbprint) and alg, and has tag="http-message-signatures-directory".
// verifyDirectoryResponse also accepts a response signature that carries no alg, as the
// Appendix E.2.3 example of draft-ietf-webbotauth-httpsig-protocol-01 does.
// "@authority";req takes its value from the request that fetched the directory, so the
// signature cannot be served again under a different host. TS port of
// sdk/go/helpers/directory.go.

import { stdBase64, utf8Bytes } from "../src/base64url.ts";
import { verifyEd25519 } from "../src/ed25519.ts";
import { thumbprint } from "../src/thumbprint.ts";
import { DirectoryResponseTag } from "../src/wire.ts";
import { algAccepted, type ParsedSignature, parseSignatureHeaders } from "./multisig-parse.ts";
import { buildSignatureBase, contentDigest, signatureInputInner } from "./sign-request.ts";
import { readHeader } from "./verify-request.ts";
import { MAX_FUTURE_SKEW_SEC } from "./verify-signature.ts";
import { type CoveredComponent, coversComponent, plain } from "./wba.ts";

/** The three header values a key directory's response carries for its response
 * signatures, ready to set on the response. */
export interface DirectoryResponseSignature {
	contentDigest: string;
	signatureInput: string;
	signature: string;
}

/** The validity window of a directory response's signatures, as unix-seconds: their
 * created and expires parameters. The window is the caller's, since a directory response
 * is cached and may be signed for longer than a request. */
export interface DirectoryResponseWindow {
	created: number;
	expires: number;
}

import { RefusalError } from "../src/refusal.ts";

/** One key a directory response is signed with: the private key and its keyid, the
 * RFC 7638 thumbprint of a key the directory lists. */
export interface DirectoryResponseSigner {
	privKey: CryptoKey;
	keyid: string;
}

/** Why a directory response could not be checked at all: its Content-Digest does not
 * match the body ("digest_mismatch"), or it carries no Content-Digest or no response
 * signature ("unsigned"). */
export class DirectoryResponseError extends RefusalError {
	declare readonly reason: "digest_mismatch" | "unsigned";
	constructor(reason: "digest_mismatch" | "unsigned", message: string) {
		super(reason, message);
		this.name = "DirectoryResponseError";
	}
}

// The covered set of a directory response signature, in the order a FORA signer emits
// it.
const DIRECTORY_RESPONSE_COVERED: readonly CoveredComponent[] = [
	{ name: "@authority", params: [{ key: "req", value: true }] },
	plain("content-digest"),
];

// directoryResponseValue resolves the two components a directory response signature
// covers: the authority, lowercased, and the Content-Digest value.
function directoryResponseValue(authority: string, digest: string): (c: CoveredComponent) => string {
	return (c) => (c.name.toLowerCase() === "@authority" ? authority.toLowerCase() : digest);
}

/**
 * signDirectoryResponse signs a key directory response once per signer, labels
 * sig1..sigN in order. `authority` is the host[:port] the directory is served under,
 * exactly as a client's request names it: lowercase, and without a port when it is the
 * scheme's default. `body` is the exact response body. Each signer's keyid must be the
 * RFC 7638 thumbprint of a key the body lists; a verifier matches the two. The window is
 * not capped at the request-signature limit: only expires > created > 0 is required.
 */
export async function signDirectoryResponse(
	authority: string,
	body: Uint8Array<ArrayBuffer>,
	signers: readonly DirectoryResponseSigner[],
	window: DirectoryResponseWindow,
): Promise<DirectoryResponseSignature> {
	const { created, expires } = window;
	if (authority === "") throw new Error("directory response needs the authority it is served under");
	if (signers.length === 0) throw new Error("directory response needs at least one signer");
	if (created <= 0 || expires <= created) {
		throw new Error(`directory response window must be positive: created=${created} expires=${expires}`);
	}
	const digest = await contentDigest(body);
	const inputs: string[] = [];
	const sigs: string[] = [];
	for (const [i, signer] of signers.entries()) {
		const label = `sig${i + 1}`;
		const inner = signatureInputInner({
			covered: DIRECTORY_RESPONSE_COVERED,
			keyid: signer.keyid,
			alg: "ed25519",
			created,
			expires,
			tag: DirectoryResponseTag,
		});
		const base = buildSignatureBase(DIRECTORY_RESPONSE_COVERED, directoryResponseValue(authority, digest), inner);
		const raw = await crypto.subtle.sign("Ed25519", signer.privKey, utf8Bytes(base));
		inputs.push(`${label}=${inner}`);
		sigs.push(`${label}=:${stdBase64(new Uint8Array(raw))}:`);
	}
	return { contentDigest: digest, signatureInput: inputs.join(", "), signature: sigs.join(", ") };
}

/** The response headers a directory response check reads: a WHATWG Headers, or a
 * record matched case-insensitively with repeated spellings joined. */
export type ResponseHeaders = { get(name: string): string | null } | Record<string, string | undefined>;

function headerOf(headers: ResponseHeaders, name: string): string | undefined {
	if (typeof headers.get === "function") {
		const v = (headers as { get(name: string): string | null }).get(name);
		return v === null ? undefined : v.trim();
	}
	return readHeader(headers as Record<string, string | undefined>, name);
}

/** A fetched key directory's response, as verifyDirectoryResponse reads it: `authority`
 * is the host[:port] the directory was fetched from, `headers` the response headers and
 * `body` the exact response body. */
export interface DirectoryResponse {
	authority: string;
	headers: ResponseHeaders;
	body: Uint8Array<ArrayBuffer>;
}

/**
 * verifyDirectoryResponse checks the response signatures of a fetched key directory and
 * returns the RFC 7638 thumbprints of the listed keys that signed it. `keys` are the raw
 * Ed25519 public keys the body lists, and `now` is unix seconds. A listed key that has no
 * thumbprint, one that is not 32 bytes or that is an encoding of a point of low order, is
 * skipped: it verifies no signature, and the other keys are still judged.
 *
 * The Content-Digest must match the body, or no key is verified and it throws
 * DirectoryResponseError ("digest_mismatch"). A response with no Content-Digest or no
 * signature at all throws DirectoryResponseError ("unsigned"). Otherwise each response
 * signature is judged on its own, and one that fails is ignored rather than fatal: it
 * must carry tag="http-message-signatures-directory" and either no alg or
 * alg="ed25519", cover exactly "@authority";req and content-digest, carry created no
 * later than now plus the 300-second skew and expires no earlier than now, and verify
 * under the listed key whose thumbprint its keyid names.
 */
export async function verifyDirectoryResponse(
	{ authority, headers, body }: DirectoryResponse,
	keys: readonly Uint8Array<ArrayBuffer>[],
	now: number,
): Promise<Set<string>> {
	const digest = headerOf(headers, "content-digest");
	if (digest === undefined || digest === "") {
		throw new DirectoryResponseError("unsigned", "key directory response carries no Content-Digest");
	}
	if (digest !== (await contentDigest(body))) {
		throw new DirectoryResponseError(
			"digest_mismatch",
			"key directory response Content-Digest does not match its body",
		);
	}
	const parsed = parseSignatureHeaders(headerOf(headers, "signature-input"), headerOf(headers, "signature"));
	if (!parsed.ok) throw new DirectoryResponseError("unsigned", "key directory response carries no usable signature");
	const byThumb = new Map<string, Uint8Array<ArrayBuffer>>();
	for (const k of keys) {
		const tp = await thumbprint(k).catch(() => undefined);
		if (tp !== undefined) byThumb.set(tp, k);
	}
	const verified = new Set<string>();
	for (const sig of parsed.value) {
		const pub = byThumb.get(sig.keyid);
		if (pub === undefined || !paramsValid(sig, now)) continue;
		const base = buildSignatureBase(sig.covered, directoryResponseValue(authority, digest), sig.rawInner);
		if (await verifyEd25519(pub, sig.signature, utf8Bytes(base))) verified.add(sig.keyid);
	}
	return verified;
}

// paramsValid applies the per-signature rules other than the Ed25519 check: tag, alg
// (when present, ed25519), covered set and window.
function paramsValid(sig: ParsedSignature, now: number): boolean {
	if (sig.tag !== DirectoryResponseTag || !algAccepted(sig)) return false;
	if (sig.covered.length !== DIRECTORY_RESPONSE_COVERED.length) return false;
	if (!DIRECTORY_RESPONSE_COVERED.every((want) => coversComponent(sig.covered, want))) return false;
	if (!sig.created || !sig.expires) return false;
	return sig.created <= now + MAX_FUTURE_SKEW_SEC && sig.expires >= now;
}
