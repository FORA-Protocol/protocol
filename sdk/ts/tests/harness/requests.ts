// The collaborators and row types the request-signature and signed-URL replays share.

import {
	appendSignature,
	type SignedRequest,
	type SignRequestOptions,
	signRequest,
} from "@fora-protocol/sdk-l1/core/sign-request";
import type { OutboundInit, OutboundSend } from "@fora-protocol/sdk-l1/core/signing-transport";
import { type MultisigVerifyHeaders, verifyMultisigRequestServer } from "../../core/verify-multisig-request.ts";
import type { ReplayStore, RequestKeyResolver, VerifyRequestHeaders } from "../../core/verify-request.ts";
import { wbaDirectoryURL } from "../../resolvers/edge.ts";
import { AGENT_KEY_HEADER } from "../../src/pop.ts";
import { type VerifyDeps, type VerifyResult, verifyEd25519SignedUrl } from "../../src/verify.ts";
import { SignatureAgentHeader } from "../../src/wire.ts";
import type { NewClock } from "./clocks.ts";
import { b64urlToBytes, hexToBytes } from "./keys.ts";

/** A resolver that finds a key only under the directory it was registered in, and
 * records every (directory, keyid) it was asked for. */
export function directoryResolver(
	entries: Array<{ directory: string; keyid: string; pub: Uint8Array<ArrayBuffer> }>,
): RequestKeyResolver & { calls: Array<[string, string]> } {
	const keys = new Map(entries.map((e) => [`${e.directory} ${e.keyid}`, e.pub]));
	const calls: Array<[string, string]> = [];
	return {
		calls,
		resolve(keyid, directory) {
			calls.push([directory, keyid]);
			return keys.get(`${directory} ${keyid}`);
		},
	};
}

/** A resolver keyed by keyid alone, whatever the directory, that records every keyid it
 * was asked for. */
export function keyidResolver(keys: Record<string, Uint8Array<ArrayBuffer>>): RequestKeyResolver & { calls: string[] } {
	const calls: string[] = [];
	return {
		calls,
		resolve(keyid) {
			calls.push(keyid);
			return keys[keyid];
		},
	};
}

/** A replay store over one in-memory set; the SDK ships none. It also records the time each
 * nonce was asked to be kept (`kept`, in seconds), for a test of how long the SDK says a store
 * must hold one. */
export function memoryReplayStore(): ReplayStore & { kept: Map<string, number> } {
	const seen = new Set<string>();
	const kept = new Map<string, number>();
	return {
		kept,
		async seenNonce(nonce) {
			return seen.has(nonce);
		},
		async seenOrAdd(nonce, ttlSeconds) {
			if (seen.has(nonce)) return true;
			seen.add(nonce);
			kept.set(nonce, ttlSeconds);
			return false;
		},
	};
}

/** A clock that always reads `now`, in the unit its reader takes (seconds or milliseconds). */
export const fixedClock = (now: number) => () => now;

/** The header columns of a request-signature vector. */
export interface SignedHeaderColumns {
	content_digest: string;
	signature_input: string;
	signature: string;
	authorization: string;
	signature_agent: string;
	/** An X-Entitlement-Token value the signature does not cover. */
	entitlement?: string;
	/** Names the request does NOT carry. */
	omit_headers?: string[];
	/** Field lines added beside the base ones, spelled in a different case. */
	extra_headers?: Record<string, string>;
}

/** The request part of a single-signature verify vector: its name, the request it
 * rebuilds, its header columns, and the key and clock the verifier is given (Go's
 * verifyRequestRow). */
export type VerifyRequestRow = SignedHeaderColumns & {
	name: string;
	method: string;
	url: string;
	body_hex: string;
	keyid: string;
	resolver_keyid: string;
	resolver_pubkey_b64url: string;
	now: number;
};

/** A request's signature fields as a signer returns them: a SignedRequest, or the same
 * fields from another signer. */
export type SignedFields = Pick<
	SignedRequest,
	"contentDigest" | "signatureInput" | "signature" | "authorization" | "signatureAgent"
>;

/** Each base header of a signed message, and the vector column it is read from. */
const BASE_HEADERS = [
	["content-digest", "content_digest"],
	["signature-input", "signature_input"],
	["signature", "signature"],
	["authorization", "authorization"],
	["signature-agent", "signature_agent"],
] as const;

/** The header bag a vector or a signer's fields describe: each base header whose column
 * the vector has, minus what the request does not carry, plus any extra field line
 * spelled in another case. The omitted names are deleted after the base ones are set, so
 * a face sees a covered name with no field line rather than an empty one; the extras land
 * after the base ones, so the join order matches the order the oracle added them. */
export function headersFor(signed: Partial<SignedHeaderColumns> | SignedFields): VerifyRequestHeaders {
	const v: Partial<SignedHeaderColumns> =
		"contentDigest" in signed
			? {
					content_digest: signed.contentDigest,
					signature_input: signed.signatureInput,
					signature: signed.signature,
					authorization: signed.authorization,
					signature_agent: signed.signatureAgent,
				}
			: signed;
	const headers: VerifyRequestHeaders = {};
	const bag = headers as Record<string, string | undefined>;
	for (const [name, column] of BASE_HEADERS) if (v[column] !== undefined) bag[name] = v[column];
	if (v.entitlement) headers["x-entitlement-token"] = v.entitlement;
	for (const name of v.omit_headers ?? []) delete bag[name.toLowerCase()];
	for (const [name, value] of Object.entries(v.extra_headers ?? {})) bag[name] = value;
	return headers;
}

/** One hop of a multi-signature vector. */
export type MultisigHop = {
	keyid: string;
	pubkey_b64url: string;
	seed_hex: string;
	directory: string;
	nonce?: string;
	cover_previous?: boolean;
};

/** A row of multisig-chain-vectors.json. */
export type MultisigChainVector = SignedHeaderColumns & {
	name: string;
	method: string;
	url: string;
	body_hex: string;
	created: number;
	expires: number;
	hops: MultisigHop[];
	max_signatures: number;
	expected_keyids: string[] | null;
	expected_directories: string[] | null;
	expected_accept_signature?: string;
	/** accepted or refused:<token>. */
	outcome: string;
};

/** The sign options of one hop of `v`: the vector's request, signed as the hop. */
export function hopRequest(v: MultisigChainVector, hop: MultisigHop) {
	return {
		method: v.method,
		url: v.url,
		body: hexToBytes(v.body_hex),
		authorization: v.authorization,
		signatureAgent: hop.directory,
		keyid: hop.keyid,
		created: v.created,
		expires: v.expires,
	};
}

/** What the L1 signer is asked for hop `hop` of `v`, under `nonce`: the hop's request, and whether it covers
 * the signature before it. */
export function hopOptions(v: MultisigChainVector, hop: MultisigHop, nonce: string): SignRequestOptions {
	return { ...hopRequest(v, hop), nonce, coverPrevious: hop.cover_previous ?? false };
}

/** One call a capturing send was handed. */
export type Captured = { url: string; init: OutboundInit };

/** A send that answers 200 and records every call it was handed. */
export function capturingSend(): { send: OutboundSend<{ status: number }>; calls: Captured[] } {
	const calls: Captured[] = [];
	const send: OutboundSend<{ status: number }> = async (url, init) => {
		calls.push({ url, init });
		return { status: 200 };
	};
	return { send, calls };
}

/** The Signature-Agent spelling the signer emits. It is lowercase, so a merge over a
 * caller's own headers replaces rather than duplicates: two field lines under one
 * covered name break the rebuilt signature base. It is derived from the exported
 * constant, never written as a literal. */
export const SIGNATURE_AGENT_EMITTED = SignatureAgentHeader.toLowerCase();

/** The nonce parameter of a Signature-Input, its value in group 1. */
export const NONCE_PARAM = /;nonce="([^"]*)"/;

/** The nonce a Signature-Input carries, or undefined when it carries none. */
export function nonceOf(signatureInput: string | undefined): string | undefined {
	return NONCE_PARAM.exec(signatureInput ?? "")?.[1];
}

/** The Signature-Input with its nonce parameter removed, for a comparison that ignores the
 * one member of a signature that is fresh on every signing. */
export function withoutNonce<T extends string | undefined>(signatureInput: T): T {
	return signatureInput?.replace(NONCE_PARAM, "") as T;
}

/** The nonce a Signature-Input carries; the test fails when it carries none. */
export function requireNonce(signatureInput: string): string {
	const nonce = nonceOf(signatureInput);
	if (nonce === undefined) throw new Error(`no nonce in ${signatureInput}`);
	return nonce;
}

/** A signed-URL key resolver that records every kid it was asked for, then returns what
 * `answer` returns for it, or rejects with what `answer` throws. */
export function recordingKeyResolver(answer: (kid: string | undefined) => Uint8Array<ArrayBuffer> | undefined): {
	asked: Array<string | undefined>;
	resolveKey: VerifyDeps["resolveKey"];
} {
	const asked: Array<string | undefined> = [];
	return {
		asked,
		async resolveKey(kid) {
			asked.push(kid);
			return answer(kid);
		},
	};
}

/** The verify deps at `nowMs` whose resolver answers `key` for `kid` alone. */
export function signedUrlDepsUnder(kid: string, key: Uint8Array<ArrayBuffer>, nowMs: number): VerifyDeps {
	return { now: fixedClock(nowMs), resolveKey: async (asked) => (asked === kid ? key : undefined) };
}

/** verifyEd25519SignedUrl of `signedUrl` under signedUrlDepsUnder(kid, key, nowMs). */
export function verifySignedUrlUnder(
	signedUrl: string,
	kid: string,
	key: Uint8Array<ArrayBuffer>,
	nowMs: number,
): Promise<VerifyResult> {
	return verifyEd25519SignedUrl(signedUrl, signedUrlDepsUnder(kid, key, nowMs));
}

/** verifySignedUrlUnder of a signed-URL corpus row's URL at `nowMs`, with the row's key
 * for the row's kid. */
export async function verifySignedUrlRow(
	row: { signed_url: string; pub_b64url: string; kid: string },
	nowMs: number,
): Promise<VerifyResult> {
	return verifySignedUrlUnder(row.signed_url, row.kid, b64urlToBytes(row.pub_b64url), nowMs);
}

/** keyDirectoryOf is the key directory URL an accepted verdict names, computed from its
 * signatureAgent origin: the TypeScript verdicts carry no key directory field until the
 * port adds one, and then this one function changes to read it; its callers pass the
 * verdict. */
export function keyDirectoryOf(verdict: { signatureAgent?: string }): string {
	return wbaDirectoryURL("https", new URL(verdict.signatureAgent ?? "").host);
}

/** The columns of a row of pop-vectors.json that become the delivery fetch's headers. */
export type PopRowHeaderColumns = {
	presented_key_b64url: string;
	signature_input: string;
	signature: string;
	signature_agent: string;
};

/** The headers of the delivery fetch a row of pop-vectors.json describes: the presented key
 * and, when the row carries them, the three signature headers ("" means absent). */
export function popRowHeaders(v: PopRowHeaderColumns): Headers {
	const h = new Headers();
	h.set(AGENT_KEY_HEADER, v.presented_key_b64url);
	if (v.signature_input !== "") h.set("signature-input", v.signature_input);
	if (v.signature !== "") h.set("signature", v.signature);
	if (v.signature_agent !== "") h.set("signature-agent", v.signature_agent);
	return h;
}

/** A row of sign-request-vectors.json: a request, the signer that signed it, and what it signed and sent. */
export type SignRequestVector = {
	name: string;
	method: string;
	url: string;
	body_hex: string;
	authorization: string;
	/** The key-directory ORIGIN the signer was given; the header it emits is in `emitted_headers`. */
	signature_agent: string;
	append_only?: boolean;
	keyid: string;
	created: number;
	expires: number;
	/** The RFC 9421 nonce the oracle signed with; absent when it signed without one. */
	nonce?: string;
	signer_seed_hex: string;
	pubkey_b64url: string;
	content_digest: string;
	signature_base: string;
	signature_input: string;
	signature: string;
	/** What the SIGNER puts on a bare request: what is SENT, as against every other field, which
	 * records what was SIGNED. A LIST per name because that is what the verifier reads: it joins
	 * repeated values with ", " before rebuilding the base. */
	emitted_headers: Record<string, string[]>;
};

/** What the L1 signer signs for the request `v` describes, under `nonce` (the vector's own by
 * default). An append-only vector goes through the appender on an unsigned request, which must
 * equal signRequest. */
export function signVector(
	priv: CryptoKey,
	v: SignRequestVector,
	nonce: string = v.nonce ?? "",
): Promise<SignedRequest> {
	const opts = {
		method: v.method,
		url: v.url,
		body: hexToBytes(v.body_hex),
		authorization: v.authorization,
		signatureAgent: v.signature_agent,
		keyid: v.keyid,
		created: v.created,
		expires: v.expires,
		nonce,
	};
	return v.append_only === true
		? appendSignature(priv, { signatureInput: "", signature: "" }, opts)
		: signRequest(priv, opts);
}

/** A resolver that publishes each hop of a multi-signature row under the directory it names. */
export const hopResolver = (hops: MultisigHop[]) =>
	directoryResolver(hops.map((h) => ({ directory: h.directory, keyid: h.keyid, pub: b64urlToBytes(h.pubkey_b64url) })));

/** What a test sets on the multi-signature verifier beside the row: the budget, the lifetime
 * bound and the store. */
export interface VerifyChainOptions {
	maxSignatures?: number | undefined;
	maxSignatureAge?: number | undefined;
	replayStore?: ReplayStore;
}

/** The multi-signature face's verdict on the row `v`, at the middle of its window, with a store of its
 * own and the row's budget unless `options` say otherwise. */
export function verifyChain(
	v: MultisigChainVector,
	clock: NewClock,
	headers: MultisigVerifyHeaders = headersFor(v),
	options: VerifyChainOptions = {},
) {
	return verifyMultisigRequestServer({
		method: v.method,
		url: v.url,
		body: hexToBytes(v.body_hex),
		headers,
		resolve: hopResolver(v.hops),
		replayStore: memoryReplayStore(),
		now: clock(Math.floor((v.created + v.expires) / 2) * 1000).unix,
		maxSignatures: v.max_signatures,
		...options,
	});
}

/** A resolver that serves the key a verify row names for the keyid it names, recording every keyid asked for. */
export function resolverForRow(v: VerifyRequestRow): RequestKeyResolver & { calls: string[] } {
	const keys: Record<string, Uint8Array<ArrayBuffer>> = {};
	if (v.resolver_pubkey_b64url) keys[v.resolver_keyid ?? v.keyid] = b64urlToBytes(v.resolver_pubkey_b64url);
	return keyidResolver(keys);
}

/** The request a verify row describes, as the single-signature face takes it: its request line, body and
 * headers, the key its row serves, `replayStore`, and `now`, a clock of epoch seconds (the row's own
 * instant is `v.now`). */
export function requestOfRow(v: VerifyRequestRow, replayStore: ReplayStore, now: () => number) {
	return {
		method: v.method,
		url: v.url,
		body: hexToBytes(v.body_hex),
		headers: headersFor(v),
		resolve: resolverForRow(v),
		replayStore,
		now,
	};
}
