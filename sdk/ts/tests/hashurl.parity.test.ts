// HashURL parity (TypeScript side) (parity guard).
//
// sdk/ts `hashUrl(signed)` MUST reproduce the sdk/go oracle: SHA-256 over the
// VERBATIM URL bytes (opaque bytes, no WHATWG renormalization), returning the
// raw 32-byte digest (the transaction_log.signed_url_hash). The shared vectors
// at sdk/go/helpers/testdata/hashurl-vectors.json carry {name, url, sha256_hex,
// outcome}. The TS face is async (crypto.subtle.digest); the vector encodes the
// digest as hex.
//
// These faces now exist; the suite is green and guards cross-language parity.
import { describe } from "vitest";
import vectorsFile from "../../go/helpers/testdata/hashurl-vectors.json";
import { hashUrl } from "../src/hashurl.ts";
import { ACCEPTED, expectedOutcome, rows } from "./harness/corpus.ts";
import { bytesToHex } from "./harness/keys.ts";
import { expect, test } from "./harness/test.ts";

const vectors = vectorsFile.vectors;

describe("sdk/ts hashUrl matches the sdk/go oracle vectors", () => {
	test("hashurl vector set is non-empty", () => {
		expect(vectors.length).toBeGreaterThan(0);
	});

	test.for(rows<(typeof vectors)[number]>("hashurl"))("$pointer: hex(hashUrl) === $row.sha256_hex", async ({
		pointer,
		row: v,
	}) => {
		const digest = await hashUrl(v.url);
		// hashUrl digests any string and refuses none: returning is its accepted outcome.
		expect(expectedOutcome(pointer, v.outcome)).toBe(ACCEPTED);
		expect(digest.length).toBe(32);
		expect(bytesToHex(digest)).toBe(v.sha256_hex);
	});
});
