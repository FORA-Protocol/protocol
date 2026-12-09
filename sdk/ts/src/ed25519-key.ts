// The size of an Ed25519 public key, which every reader of a key document and every verifier
// checks a decoded key against, and the test for a key of low order, which thumbprint and the
// directory key decoder refuse.

import { ed25519 } from "@noble/curves/ed25519.js";

/** The length in bytes of a raw Ed25519 public key. */
export const ED25519_PUBLIC_KEY_BYTES = 32;

/** Whether `raw`, a raw Ed25519 public key, is an encoding of a point of low order. @noble/curves
 * decodes it under ZIP-215, which also accepts the non-canonical encodings, and tests the point's
 * order; that refuses the encodings go-jose v4.1.9 refuses as a key (weakEd25519PublicKeys in its
 * jwk.go), through which the Go SDK refuses one. Bytes that decode to no point are not of low
 * order. */
export function isLowOrderEd25519Key(raw: Uint8Array): boolean {
	let point: ReturnType<typeof ed25519.Point.fromBytes>;
	try {
		point = ed25519.Point.fromBytes(raw, true);
	} catch {
		return false;
	}
	return point.isSmallOrder();
}
