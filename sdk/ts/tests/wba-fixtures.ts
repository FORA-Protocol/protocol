// Shared fixtures for the Web Bot Auth profile suites. Other parity suites use its
// decoding of the Go-emitted vectors' hex and base64url fields too. It holds that
// decoding, importing a vector's Ed25519 seed as a signing key, a resolver keyed by
// (directory, keyid) so a signature resolved through the wrong Signature-Agent member
// finds no key, a signed-URL key resolver that records each kid it is asked for, the
// verification of a signed-URL corpus row through it, an in-memory replay store, the
// header bag a verify vector describes, and, for the signing-transport suites, a
// throwaway signer, a capturing send, the emitted Signature-Agent spelling and a byte
// comparison. rowRefusal reads a corpus row's outcome, and keyDirectoryOf names an
// accepted verdict's key directory.
// For the client suites: recordingSend, a unary send that records every request and
// answers a fixed body, and bodyOf, which reads a recorded request's JSON body; the
// requester they buy as, an agent key pair, a signed offer and its verified form, and a
// client that buys with a given key.

import { createClient, type UnaryRequest, type UnarySend } from "../client/index.ts";
import type { OutboundInit } from "../core/signing-transport.ts";
import { createVerifier, type VerifiedOffer } from "../core/verifier.ts";
import type { ReplayStore, RequestKeyResolver, VerifyRequestHeaders } from "../core/verify-request.ts";
import { wbaDirectoryURL } from "../resolvers/edge.ts";
import { decodeBase64Url } from "../src/base64url.ts";
import { hexToBytes as decodeHex } from "../src/hex.ts";
import { signOffer } from "../src/offer-sign.ts";
import { type VerifyDeps, type VerifyResult, verifyEd25519SignedUrl } from "../src/verify.ts";
import { SignatureAgentHeader } from "../src/wire.ts";

export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
	const out = decodeHex(hex);
	if (out === undefined) throw new Error(`fixture hex ${JSON.stringify(hex)} is not hex`);
	return out;
}

/** Decode a vector's base64url field with the SDK's own codec; a field that does not
 * decode is a broken fixture, so it throws. */
export function b64urlToBytes(s: string): Uint8Array<ArrayBuffer> {
	const bytes = decodeBase64Url(s);
	if (bytes === undefined) throw new Error(`fixture field is not base64url: ${s}`);
	return bytes;
}

// The fixed PKCS8 DER prefix for an Ed25519 private key; the 32-byte seed follows.
// WebCrypto cannot import a bare Ed25519 seed as "raw", so it is wrapped and imported
// as "pkcs8".
const PKCS8_ED25519_PREFIX = Uint8Array.from([
	0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

/** Import a 32-byte Ed25519 seed (hex) as a signing key; extractable when a test needs
 * to export it, for example to derive the public key. */
export async function importSigningKey(seedHex: string, extractable = false): Promise<CryptoKey> {
	const seed = hexToBytes(seedHex);
	const pkcs8 = new Uint8Array(PKCS8_ED25519_PREFIX.length + seed.length);
	pkcs8.set(PKCS8_ED25519_PREFIX, 0);
	pkcs8.set(seed, PKCS8_ED25519_PREFIX.length);
	return crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, extractable, ["sign"]);
}

/** Import a raw 32-byte Ed25519 public key as a verify key; extractable when a test hands
 * it to a signer that exports it. */
export async function importVerifyKeyBytes(raw: Uint8Array<ArrayBuffer>, extractable = false): Promise<CryptoKey> {
	return crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, extractable, ["verify"]);
}

/** Import a base64 (standard or url alphabet) raw 32-byte Ed25519 public key as a verify key. */
export async function importVerifyKey(pubB64: string, extractable = false): Promise<CryptoKey> {
	return importVerifyKeyBytes(b64urlToBytes(pubB64), extractable);
}

/** The verify key that matches a 32-byte Ed25519 seed (hex). WebCrypto has no
 * seed-to-public-key operation, so the seed is imported as an extractable private key
 * and its public half (the JWK x member) is imported back as a verify key. */
export async function publicKeyForSeed(seedHex: string): Promise<CryptoKey> {
	const jwk = (await crypto.subtle.exportKey("jwk", await importSigningKey(seedHex, true))) as JsonWebKey;
	// kty, crv and x are always present on an exported Ed25519 JWK; the ?? fallbacks pin
	// the string type under exactOptionalPropertyTypes.
	const pubJwk: JsonWebKey = { kty: jwk.kty ?? "OKP", crv: jwk.crv ?? "Ed25519", x: jwk.x ?? "" };
	return crypto.subtle.importKey("jwk", pubJwk, { name: "Ed25519" }, false, ["verify"]);
}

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

/** A signed-URL key resolver that records every kid it was asked for, then returns what
 * `answer` returns for it, or rejects with what `answer` throws. */
export function recordingKeyResolver<K>(answer: (kid: string | undefined) => K | undefined): {
	asked: Array<string | undefined>;
	resolveKey: VerifyDeps<K>["resolveKey"];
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

/** verifyEd25519SignedUrl of a signed-URL corpus row's URL at `nowMs`, through a
 * recordingKeyResolver that answers the row's key for the row's kid. */
export async function verifySignedUrlRow(
	row: { signed_url: string; pub_b64url: string; kid: string },
	nowMs: number,
): Promise<VerifyResult> {
	const pub = await importVerifyKey(row.pub_b64url);
	const resolver = recordingKeyResolver((kid) => (kid === row.kid ? pub : undefined));
	return verifyEd25519SignedUrl(row.signed_url, { now: () => nowMs, resolveKey: resolver.resolveKey });
}

/** The agent directory most live-signed fixtures sign as. */
export const AGENT_DIRECTORY = "https://agent.example";

/** An in-test replay store the SDK orchestrates over (seenNonce / seenOrAdd). The SDK
 * ships no default store, so replay state lives entirely here. */
export function memoryReplayStore(): ReplayStore {
	const seen = new Set<string>();
	return {
		async seenNonce(nonce) {
			return seen.has(nonce);
		},
		async seenOrAdd(nonce) {
			if (seen.has(nonce)) return true;
			seen.add(nonce);
			return false;
		},
	};
}

/** The wire columns of a verify vector: the request it rebuilds, and the columns the
 * header bag is built from. Every verify vector type extends it. */
export type VerifyVectorColumns = {
	method: string;
	url: string;
	body_hex: string;
	content_digest: string;
	signature_input: string;
	signature: string;
	authorization: string;
	signature_agent: string;
	entitlement?: string;
	omit_headers?: string[];
	extra_headers?: Record<string, string>;
};

/** The request part of a single-signature verify vector: its name, the wire columns,
 * and the key and clock the verifier is given (Go's verifyRequestRow). */
export type VerifyRequestRow = VerifyVectorColumns & {
	name: string;
	keyid: string;
	resolver_keyid: string;
	resolver_pubkey_b64url: string;
	now: number;
};

/** verifyVectorHeaders is the header bag a verify vector describes: the base five from
 * the scalar columns, the entitlement header when the vector carries one, a name in
 * omit_headers dropped (absent is not empty), and each extra field line added AFTER the
 * base ones, so the join order is the order the oracle added them. The
 * repeated_field_lines_* rows test exactly that order, so every replay builds the bag
 * here. */
export function verifyVectorHeaders(v: VerifyVectorColumns): VerifyRequestHeaders {
	const headers: VerifyRequestHeaders = {
		"content-digest": v.content_digest,
		"signature-input": v.signature_input,
		signature: v.signature,
		authorization: v.authorization,
		"signature-agent": v.signature_agent,
	};
	if (v.entitlement) headers["x-entitlement-token"] = v.entitlement;
	const bag = headers as Record<string, string | undefined>;
	for (const name of v.omit_headers ?? []) delete bag[name.toLowerCase()];
	for (const [name, value] of Object.entries(v.extra_headers ?? {})) bag[name] = value;
	return headers;
}

/** rowRefusal is the refusal token a corpus row's outcome records: "" for "accepted",
 * the token for "refused:<token>". ADR-002 holds the format. */
export function rowRefusal(outcome: string): string {
	if (outcome === "accepted") return "";
	const token = outcome.slice("refused:".length);
	if (!outcome.startsWith("refused:") || token === "") {
		throw new Error(`outcome ${outcome} is neither accepted nor refused:<token>`);
	}
	return token;
}

/** keyDirectoryOf is the key directory URL an accepted verdict names, computed from its
 * signatureAgent origin: the TypeScript verdicts carry no key directory field until the
 * port adds one, and then this one function changes to read it; its callers pass the
 * verdict. */
export function keyDirectoryOf(verdict: { signatureAgent?: string }): string {
	return wbaDirectoryURL("https", new URL(verdict.signatureAgent ?? "").host);
}

/** A freshly generated Ed25519 signer for transport tests that pin plumbing, not byte
 * parity: any real key works. pub is the raw public key, for a verifier's resolver. */
export async function genSigner(signatureAgent: string = AGENT_DIRECTORY): Promise<{
	privKey: CryptoKey;
	pub: Uint8Array<ArrayBuffer>;
	keyid: string;
	signatureAgent: string;
}> {
	const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
	const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
	return { privKey: kp.privateKey, pub, keyid: "test-key.v1", signatureAgent };
}

/** One request a capturing send received. */
export type Captured = { url: string; init: OutboundInit };

/** The WHATWG-fetch-shaped send a signing transport wraps, faked: it records every
 * forwarded call, so a test can read the stamped headers and the forwarded body, and
 * answers 200. */
export function capturingSend(): {
	send: (url: string, init: OutboundInit) => Promise<{ status: number }>;
	calls: Captured[];
} {
	const calls: Captured[] = [];
	const send = async (url: string, init: OutboundInit) => {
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

/** Whether two byte arrays hold the same bytes; two absent arrays are equal. */
export function bytesEqual(a: Uint8Array | undefined, b: Uint8Array | undefined): boolean {
	if (a === undefined || b === undefined) return a === b;
	if (a.length !== b.length) return false;
	for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
	return true;
}

/** A unary send that records every request it is handed and answers `answer` as JSON
 * with `status`. */
export function recordingSend(answer: unknown, status = 200): { send: UnarySend; seen: UnaryRequest[] } {
	const seen: UnaryRequest[] = [];
	const send: UnarySend = async (req) => {
		seen.push(req);
		return { status, body: JSON.stringify(answer) };
	};
	return { send, seen };
}

/** The JSON body of a recorded request. */
export function bodyOf(req: UnaryRequest): Record<string, unknown> {
	return JSON.parse(new TextDecoder().decode(req.body)) as Record<string, unknown>;
}

/** The requester the client suites buy as. */
export const REQUESTER = { id: "agent-1", domain: "agent.test", type: "REQUESTER_TYPE_AGENT" };

export async function agentKeys(): Promise<CryptoKeyPair> {
	return (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
}

/** A signed offer plus the raw public key that verifies it. */
export async function signedOffer(exchange = "exchange.test", fields: Record<string, unknown> = {}) {
	const kp = await agentKeys();
	const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey)) as Uint8Array<ArrayBuffer>;
	const offer: Record<string, unknown> = {
		offer_id: "offer-1",
		exchange,
		expires_at: "2099-01-01T00:00:00Z",
		...fields,
	};
	const signature = await signOffer(offer, kp.privateKey);
	return {
		offer: { ...offer, signature, signature_algorithm: "EdDSA" } as Record<string, unknown>,
		publicKey,
	};
}

/** The offer, verified by a strict Verifier keyed with publicKey. */
export async function verifiedOffer(publicKey: Uint8Array<ArrayBuffer>, offer: unknown): Promise<VerifiedOffer> {
	const verifier = createVerifier("strict", {
		resolve: async () => publicKey,
		now: () => Date.parse("2024-01-01T00:00:00Z"),
	});
	const result = await verifier.sort([offer]);
	const first = result.verified[0];
	if (first === undefined) throw new Error(`offer did not verify: ${result.rejected[0]?.reason}`);
	return first;
}

/** A client that buys as agent.v1 with privKey, sending through send. */
export function buyingClient(privKey: CryptoKey, send: UnarySend) {
	return createClient("https://exchange.test", {
		requester: REQUESTER,
		signer: { privKey, keyid: "agent.v1" },
		signatureAgent: "https://agent.test",
		send,
	});
}

/** A verified offer and a client that buys it as agent.v1, recording what it sends. */
export async function purchaseFixture() {
	const { offer, publicKey } = await signedOffer();
	const accepted = await verifiedOffer(publicKey, offer);
	const keys = await agentKeys();
	const { send, seen } = recordingSend({ ver: "1.0" });
	return { offer, publicKey, accepted, keys, seen, client: buyingClient(keys.privateKey, send) };
}
