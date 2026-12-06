// The bytes and Ed25519 keys the SDK tests sign and verify with.

import { decodeBase64Url, utf8Bytes } from "@fora-protocol/sdk-l1/base64url";
import { generateKey } from "@fora-protocol/sdk-l1/identity";
import { exportRawPublicKey, thumbprint } from "@fora-protocol/sdk-l1/thumbprint";
import { hexToBytes as decodeHex } from "../../src/hex.ts";

/** A fixture's hex field decoded by the SDK's own decoder; a field that is not hex is a
 * broken fixture, so it throws. */
export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
	const out = decodeHex(hex);
	if (out === undefined) throw new Error(`fixture field is not hex: ${JSON.stringify(hex)}`);
	return out;
}

export function bytesToHex(bytes: Uint8Array): string {
	let out = "";
	for (let i = 0; i < bytes.length; i += 1) out += (bytes[i] as number).toString(16).padStart(2, "0");
	return out;
}

/** The SHA-256 digest of `bytes`. */
export async function sha256Bytes(bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
	return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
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

/** Whether `signature` is a valid Ed25519 signature of `message` under the raw public key `pub`,
 * by WebCrypto: the check a test makes of what a signer produced, with no SDK verifier in it. */
export async function ed25519Verifies(
	pub: Uint8Array<ArrayBuffer>,
	signature: Uint8Array<ArrayBuffer>,
	message: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
	return crypto.subtle.verify("Ed25519", await importVerifyKey(pub), signature, message);
}

/** Import a raw 32-byte Ed25519 public key, given as bytes or as base64 or base64url
 * text, as a verify key; extractable when a test hands it to a signer that exports it. */
export async function importVerifyKey(pub: Uint8Array<ArrayBuffer> | string, extractable = false): Promise<CryptoKey> {
	const raw = typeof pub === "string" ? b64urlToBytes(pub) : pub;
	return crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, extractable, ["verify"]);
}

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

/** An Ed25519 key a test signs with or verifies against (ADR-005 `keys`): the identity, the
 * names the vocabulary gives its halves, its public JWK and the signer options a client
 * takes. */
export interface KeyPair extends Ed25519Identity {
	/** The name the key was seeded from, or the seed's hex for `keys.fromSeed`. */
	name: string;
	private: CryptoKey;
	public: CryptoKey;
	jwk: JsonWebKey;
	/** The 32-byte seed the key derives from, for a signer that takes the private JWK. */
	seed: Uint8Array<ArrayBuffer>;
	/** The `signer` option of a client or a signing transport, signing under `keyid`. */
	signer(keyid: string): { privKey: CryptoKey; keyid: string };
	/** The raw Ed25519 signature over `data`. */
	sign(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>>;
}

async function keyPairOf(name: string, id: Ed25519Identity, seed: Uint8Array<ArrayBuffer>): Promise<KeyPair> {
	return {
		...id,
		name,
		seed,
		private: id.keyPair.privateKey,
		public: id.keyPair.publicKey,
		jwk: await crypto.subtle.exportKey("jwk", id.keyPair.publicKey),
		signer: (keyid) => ({ privKey: id.keyPair.privateKey, keyid }),
		sign: async (data) => new Uint8Array(await crypto.subtle.sign("Ed25519", id.keyPair.privateKey, data)),
	};
}

const named = new Map<string, Promise<KeyPair>>();

/** The key `name` seeds: its seed is the SHA-256 of the name, so two names never share a
 * key. Cached for the run. */
export function namedKey(name: string): Promise<KeyPair> {
	let key = named.get(name);
	if (key === undefined) {
		key = crypto.subtle.digest("SHA-256", utf8Bytes(name)).then((seed) => seedKey(name, new Uint8Array(seed)));
		named.set(name, key);
	}
	return key;
}

async function seedKey(name: string, seed: Uint8Array): Promise<KeyPair> {
	return keyPairOf(name, await ed25519Identity(seed), new Uint8Array(seed));
}

/** The key a 32-byte Ed25519 seed (hex) derives: the one place a seed becomes a key. A
 * corpus row that pins a key uses it. */
export async function keyFromSeed(seedHex: string): Promise<KeyPair> {
	return keyPairOf(seedHex, await ed25519Identity(seedHex), hexToBytes(seedHex));
}
