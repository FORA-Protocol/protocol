// HashURL parity (TypeScript side) (parity guard).
//
// sdk/ts `hashUrl(signed)` MUST reproduce the sdk/go oracle: SHA-256 over the
// VERBATIM URL bytes (opaque bytes, no WHATWG renormalization), returning the
// raw 32-byte digest (the transaction_log.signed_url_hash). The shared vectors
// at sdk/go/helpers/testdata/hashurl-vectors.json carry {name, url, sha256_hex,
// outcome}. The
// TS face is async (crypto.subtle.digest); the vector encodes the digest as hex.
//
// These faces now exist; the suite is green and guards cross-language parity.
import { describe, expect, it } from "vitest";
import vectorsFile from "../../go/helpers/testdata/hashurl-vectors.json";
import { hashUrl } from "../src/hashurl.ts";
import { ACCEPTED, cases, expectedOutcome } from "./corpus-harness.ts";

const vectors = vectorsFile.vectors;

function toHex(bytes: Uint8Array): string {
	let out = "";
	for (let i = 0; i < bytes.length; i += 1) out += (bytes[i] as number).toString(16).padStart(2, "0");
	return out;
}

describe("sdk/ts hashUrl matches the sdk/go oracle vectors", () => {
	it("hashurl vector set is non-empty", () => {
		expect(vectors.length).toBeGreaterThan(0);
	});

	for (const { pointer, row: v } of cases("hashurl", vectors)) {
		it(`${pointer}: hex(hashUrl) === ${v.sha256_hex}`, async () => {
			const digest = await hashUrl(v.url);
			// hashUrl digests any string and refuses none: returning is its accepted outcome.
			expect(expectedOutcome(pointer, v.outcome)).toBe(ACCEPTED);
			expect(digest.length).toBe(32);
			expect(toHex(digest)).toBe(v.sha256_hex);
		});
	}
});
