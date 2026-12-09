// Thumbprint parity (TypeScript side): thumbprint(pubkey) reproduces the RFC 7638
// JWK Thumbprint the Go oracle emits, byte-for-byte.
//
// sdk/ts `thumbprint(pubkey)` MUST reproduce, byte-for-byte, the RFC 7638 JWK
// Thumbprint the sdk/go oracle emits. The shared vectors at
// sdk/go/helpers/testdata/thumbprint-vectors.json are the cross-language guard:
// each entry is a base64url-no-pad raw 32-byte Ed25519 public key and its
// expected base64url-no-pad thumbprint (= base64url(SHA-256(canonical JWK))), or a
// refusal of a key that encodes a point of low order.
// The last vector uses the RFC 8032 Ed25519 test-vector public key.
//
// sdk/ts/src/thumbprint.ts started as the edge worker's implementation, and these
// assertions were written before the move.
import { describe } from "vitest";
import vectorsFile from "../../go/helpers/testdata/thumbprint-vectors.json";
import { RefusalError } from "../src/refusal.ts";
import { thumbprint } from "../src/thumbprint.ts";
import { expectedOutcome, ownResultApplies, refusalOutcome, rows } from "./harness/corpus.ts";
import { b64urlToBytes } from "./harness/keys.ts";
import { expect, test } from "./harness/test.ts";

type ThumbVector = { outcome: string; public_key_b64url: string; thumbprint?: string };
type ThumbVectorsFile = { vectors: ThumbVector[] };

describe("sdk/ts thumbprint matches the sdk/go oracle vectors", () => {
	const vectors = (vectorsFile as ThumbVectorsFile).vectors;

	test("vector file is non-empty", () => {
		expect(vectors.length).toBeGreaterThan(0);
	});

	test.for(rows<ThumbVector>("thumbprint"))("$pointer", async ({ pointer, row: v }) => {
		const pub = b64urlToBytes(v.public_key_b64url);
		expect(pub.length).toBe(32);
		let got: string | undefined;
		let refusal: unknown;
		try {
			got = await thumbprint(pub);
		} catch (err) {
			if (!(err instanceof RefusalError)) throw err;
			refusal = err;
		}
		expect(refusalOutcome(refusal)).toBe(expectedOutcome(pointer, v.outcome));
		if (refusal === undefined && ownResultApplies(pointer)) expect(got).toBe(v.thumbprint);
	});
});
