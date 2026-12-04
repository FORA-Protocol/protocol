// The digest a license document is checked against (see documents.ts).

import type { LicenseDocument } from "./documents-types.ts";
import { DigestMismatch } from "./errors.ts";
import type { Fetched } from "./fetch.ts";

// The WebCrypto digest each uri_digest method names.
const DIGEST_METHODS: Readonly<Record<string, string>> = { sha256: "SHA-256", sha384: "SHA-384", sha512: "SHA-512" };

/** verifyDigest hashes the fetched bytes with `uriDigest`'s method and compares, or
 * throws. Pure apart from the WebCrypto digest, and replayed by the license-digest
 * corpus. `uriDigest` has passed the strict License check by the time a reader calls
 * this, so its method is one of the three the contract admits; a value that is not
 * throws a plain Error. */
export async function verifyDigest(uriDigest: string, fetched: Fetched): Promise<LicenseDocument> {
	const colon = uriDigest.indexOf(":");
	const method = colon < 0 ? uriDigest : uriDigest.slice(0, colon);
	const expected = colon < 0 ? "" : uriDigest.slice(colon + 1);
	const algorithm = DIGEST_METHODS[method];
	if (algorithm === undefined) throw new Error(`uri_digest names no supported method: ${JSON.stringify(method)}`);
	const actual = hex(new Uint8Array(await crypto.subtle.digest(algorithm, fetched.body as Uint8Array<ArrayBuffer>)));
	if (!constantTimeEqual(actual, expected)) {
		throw new DigestMismatch(`document at ${fetched.url} hashes to ${method}:${actual}, the license pins ${uriDigest}`);
	}
	return { body: fetched.body, digest: `${method}:${actual}`, mediaType: fetched.mediaType, url: fetched.url };
}

// hex renders bytes as lowercase hexadecimal, the form uri_digest carries.
function hex(bytes: Uint8Array): string {
	return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// constantTimeEqual compares two strings in time that depends only on their lengths, not
// on where they first differ. Strings of different length are unequal at once: the
// length of a digest is public, fixed by its method.
function constantTimeEqual(a: string, b: string): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
	return diff === 0;
}

// --- the public readers ----------------------------------------------------------------
