// The bytes and Ed25519 keys the SDK tests sign and verify with.

import { decodeBase64Url, utf8Bytes } from "@fora-protocol/sdk-l1/base64url";
import type { Ed25519Verify } from "@fora-protocol/sdk-l1/core";
import { generateKey } from "@fora-protocol/sdk-l1/identity";
import { exportRawPublicKey, thumbprint } from "@fora-protocol/sdk-l1/thumbprint";

export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
	const out = new Uint8Array(hex.length / 2);
	for (let i = 0; i < out.length; i++) {
		out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
	}
	return out;
}

export function bytesToHex(bytes: Uint8Array): string {
	let out = "";
	for (let i = 0; i < bytes.length; i += 1) out += (bytes[i] as number).toString(16).padStart(2, "0");
	return out;
}

/** The sha256 digest of `text`, spelled `sha256:<hex>` as License.uri_digest carries it. */
export async function sha256Digest(text: string): Promise<string> {
	return `sha256:${bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8Bytes(text))))}`;
}

/** Decode base64url or standard base64 through the SDK's decoder, throwing on input it
 * refuses, so a malformed vector fails the test that reads it. */
export function b64urlToBytes(s: string): Uint8Array<ArrayBuffer> {
	const out = decodeBase64Url(s);
	if (out === undefined) throw new Error(`not base64: ${s}`);
	return out;
}

// The fixed PKCS8 DER prefix for an Ed25519 private key; the 32-byte seed follows.
// WebCrypto cannot import a bare Ed25519 seed as "raw", so it is wrapped and imported
// as "pkcs8".
const PKCS8_ED25519_PREFIX = Uint8Array.from([
	0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

/** Import a 32-byte Ed25519 seed (hex, or the bytes) as a signing key. */
export async function importSigningKey(seed: string | Uint8Array, extractable = false): Promise<CryptoKey> {
	const raw = typeof seed === "string" ? hexToBytes(seed) : seed;
	const pkcs8 = new Uint8Array(PKCS8_ED25519_PREFIX.length + raw.length);
	pkcs8.set(PKCS8_ED25519_PREFIX, 0);
	pkcs8.set(raw, PKCS8_ED25519_PREFIX.length);
	return crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, extractable, ["sign"]);
}

/** Import a raw 32-byte Ed25519 public key, given as bytes or as base64 or base64url
 * text, as a verify key; extractable when a test hands it to a signer that exports it. */
export async function importVerifyKey(pub: Uint8Array<ArrayBuffer> | string, extractable = false): Promise<CryptoKey> {
	const raw = typeof pub === "string" ? b64urlToBytes(pub) : pub;
	return crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, extractable, ["verify"]);
}

/** Whether `signature` verifies over `message` under the raw Ed25519 public key `pub`, through
 * WebCrypto: the verify primitive a test hands a verifier. */
export const verifyEd25519: Ed25519Verify = async (pub, signature, message) =>
	crypto.subtle.verify("Ed25519", await importVerifyKey(pub), signature, message);

/** An Ed25519 key pair, its raw public key, and its RFC 7638 thumbprint. */
export interface Ed25519Identity {
	keyPair: CryptoKeyPair;
	pub: Uint8Array<ArrayBuffer>;
	thumbprint: string;
}

/** A fresh key from the SDK's generateKey, or the key a 32-byte Ed25519 seed (hex, or the
 * bytes) derives, with its raw public key and its thumbprint. */
export async function ed25519Identity(seed?: string | Uint8Array): Promise<Ed25519Identity> {
	if (seed === undefined) {
		const { keyPair, thumbprint: tp } = await generateKey();
		return { keyPair, pub: await exportRawPublicKey(keyPair.publicKey), thumbprint: tp };
	}
	const jwk = await crypto.subtle.exportKey("jwk", await importSigningKey(seed, true));
	const pub = b64urlToBytes(jwk.x ?? "");
	return {
		keyPair: { privateKey: await importSigningKey(seed), publicKey: await importVerifyKey(pub, true) },
		pub,
		thumbprint: await thumbprint(pub),
	};
}

/** Whether two byte arrays hold the same bytes; two absent arrays are equal. */
export function bytesEqual(a: Uint8Array | undefined, b: Uint8Array | undefined): boolean {
	if (a === undefined || b === undefined) return a === b;
	if (a.length !== b.length) return false;
	for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
	return true;
}
