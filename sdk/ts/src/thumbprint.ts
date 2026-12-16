import { encodeBase64Url, utf8Bytes } from "./base64url.ts";
import { ED25519_PUBLIC_KEY_BYTES, isLowOrderEd25519Key } from "./ed25519-key.ts";
import { RefusalError } from "./refusal.ts";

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
 *
 * It throws an `Error` when `pubkey` is not 32 bytes, and refuses a key that is an
 * encoding of a point of low order with a `RefusalError` whose reason is
 * `low_order_key`, as the Go SDK does; the authentication page's Key Directory section
 * states why such a key is never valid.
 */
export async function thumbprint(pubkey: Uint8Array): Promise<string> {
	if (pubkey.length !== ED25519_PUBLIC_KEY_BYTES) {
		throw new Error(`thumbprint: public key must be ${ED25519_PUBLIC_KEY_BYTES} bytes`);
	}
	if (isLowOrderEd25519Key(pubkey)) {
		throw new RefusalError("low_order_key", "thumbprint: the public key is an encoding of a point of low order");
	}
	const x = encodeBase64Url(pubkey);
	const canonical = `{"crv":"Ed25519","kty":"OKP","x":"${x}"}`;
	const digest = await crypto.subtle.digest("SHA-256", utf8Bytes(canonical));
	return encodeBase64Url(new Uint8Array(digest));
}
