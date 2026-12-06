// Thumbprint parity (TypeScript side): thumbprint(pubkey) reproduces the RFC 7638
// JWK Thumbprint the Go oracle emits, byte-for-byte.
//
// sdk/ts `thumbprint(pubkey)` MUST reproduce, byte-for-byte, the RFC 7638 JWK
// Thumbprint the sdk/go oracle emits. The shared vectors at
// sdk/go/helpers/testdata/thumbprint-vectors.json are the cross-language guard:
// each entry is a base64url-no-pad raw 32-byte Ed25519 public key and its
// expected base64url-no-pad thumbprint (= base64url(SHA-256(canonical JWK))).
// The last vector uses the RFC 8032 Ed25519 test-vector public key.
//
// sdk/ts/src/thumbprint.ts started as the edge worker's implementation, and these
// assertions were written before the move.
import { describe } from "vitest";
import vectorsFile from "../../go/helpers/testdata/thumbprint-vectors.json";
import { thumbprint } from "../src/thumbprint.ts";
import { b64urlToBytes } from "./harness/keys.ts";
import { ACCEPTED } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";

type ThumbVector = { outcome: string; public_key_b64url: string; thumbprint: string };
type ThumbVectorsFile = { vectors: ThumbVector[] };

describe("sdk/ts thumbprint matches the sdk/go oracle vectors", () => {
	const vectors = (vectorsFile as ThumbVectorsFile).vectors;

	test("vector file is non-empty", () => {
		expect(vectors.length).toBeGreaterThan(0);
	});

	for (const v of vectors) {
		test(`thumbprint(${v.public_key_b64url}) === ${v.thumbprint}`, async () => {
			const pub = b64urlToBytes(v.public_key_b64url);
			expect(pub.length).toBe(32);
			const got = await thumbprint(pub);
			expect(v.outcome).toBe(ACCEPTED);
			expect(got).toBe(v.thumbprint);
		});
	}
});
