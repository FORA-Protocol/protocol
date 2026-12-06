import { encodeBase64Url, utf8Bytes } from "./base64url.ts";
import { ED25519_PUBLIC_KEY_BYTES } from "./ed25519-key.ts";

/**
 * Compute the RFC 7638 JWK Thumbprint of a raw 32-byte Ed25519 public key,
 * base64url-no-pad encoded (reference-implementation ADR-013 D4).
 *
 * The canonical JWK is fixed by RFC 7638 §3.2 for OKP keys —
 * `{"crv":"Ed25519","kty":"OKP","x":"<base64url-nopad(pubkey)>"}`, members in
 * lexicographic order, no whitespace — and the thumbprint is
 * `base64url-nopad(SHA-256(canonical JWK))`.
 *
 * This MUST stay byte-identical to the sdk/go oracle (helpers.Thumbprint, which
 * builds the same canonical JWK via go-jose). Both are pinned to the shared
 * testdata/thumbprint-vectors.json.
 */
/**
 * exportRawPublicKey returns the raw bytes of a public CryptoKey (for Ed25519, the 32
 * key bytes). WebCrypto answers a raw export with an ArrayBuffer; the Workers runtime
 * types widen the result to ArrayBuffer | JsonWebKey, so the bytes are checked here once
 * rather than cast at every caller.
 */
export async function exportRawPublicKey(key: CryptoKey): Promise<Uint8Array<ArrayBuffer>> {
	const raw: unknown = await crypto.subtle.exportKey("raw", key);
	if (typeof (raw as { byteLength?: unknown } | null)?.byteLength !== "number") {
		throw new TypeError("raw export of a public key did not return bytes");
	}
	return new Uint8Array(raw as ArrayBuffer);
}

export async function thumbprint(pubkey: Uint8Array): Promise<string> {
	if (pubkey.length !== ED25519_PUBLIC_KEY_BYTES) {
		throw new Error(`thumbprint: public key must be ${ED25519_PUBLIC_KEY_BYTES} bytes`);
	}
	const x = encodeBase64Url(pubkey);
	const canonical = `{"crv":"Ed25519","kty":"OKP","x":"${x}"}`;
	const digest = await crypto.subtle.digest("SHA-256", utf8Bytes(canonical));
	return encodeBase64Url(new Uint8Array(digest));
}
