// Key-directory response signatures (WG-00 §5.5, Appendix B.1) against the shared Go
// oracle, sdk/go/helpers/testdata/directory-response-vectors.json.
//
// verifyDirectoryResponse must report exactly the thumbprints of the listed keys whose
// response signature verifies for the authority, and throw "digest_mismatch" or
// "unsigned" where the oracle does. signDirectoryResponse, given a vector's seeds,
// authority and window, must reproduce the oracle's three headers byte for byte — the
// documented example included. A vector that states expected_base (the Web Bot Auth draft
// -01's own Appendix E.2.3 response) verifies only if its base was rebuilt byte for byte.

import { describe } from "vitest";
import directoryVectors from "../../go/helpers/testdata/directory-response-vectors.json";
import { DirectoryResponseError, signDirectoryResponse, verifyDirectoryResponse } from "../core/directory-response.ts";
import { utf8Bytes } from "../src/base64url.ts";
import { rejection } from "./harness/client.ts";
import { ACCEPTED, namedCases, refusalOutcome, rowRefusal } from "./harness/corpus.ts";
import { b64urlToBytes } from "./harness/keys.ts";
import { headersFor } from "./harness/requests.ts";
import { expect, type Keys, test } from "./harness/test.ts";

type DirectoryVector = {
	name: string;
	section?: string;
	authority: string;
	body: string;
	content_digest?: string;
	signature_input?: string;
	signature?: string;
	keys: string[];
	signer_seeds_hex: string[] | null;
	created?: number;
	expires?: number;
	now: number;
	expected_base?: string;
	/** The thumbprints of the keys whose response signature verifies. */
	verified_keys: string[];
	/** accepted, or refused:digest_mismatch | refused:unsigned. */
	outcome: string;
};

const vectors = (directoryVectors as { vectors: DirectoryVector[] }).vectors;
const [{ row: DOC_EXAMPLE }] = namedCases("directory-response", vectors, ["doc_directory_example"]);

async function signerOf(keys: Keys, seedHex: string): Promise<{ privKey: CryptoKey; keyid: string }> {
	const { keyPair, thumbprint } = await keys.fromSeed(seedHex);
	return { privKey: keyPair.privateKey, keyid: thumbprint };
}

describe("verifyDirectoryResponse matches the Go oracle", () => {
	test("the corpus carries the documented example and every refusal", () => {
		const names = new Set(vectors.map((v) => v.name));
		for (const want of [
			"doc_directory_example",
			"two_keys_one_signed",
			"expired",
			"created_in_the_future",
			"key_not_listed",
			"signed_for_another_authority",
			"body_changed",
			"unsigned",
			"wrong_tag",
			"no_authority_covered",
			// A response signature with no alg verifies, the draft's own Appendix E.2.3 among
			// them; an empty alg and another algorithm verify no key.
			"no_alg",
			"empty_alg",
			"unsupported_alg",
			"e2_3_signed_directory_response",
		]) {
			expect(names.has(want), want).toBe(true);
		}
	});

	for (const v of vectors) {
		test(`${v.name}: ${v.outcome === ACCEPTED ? `verifies ${v.verified_keys.length} key(s)` : v.outcome}`, async () => {
			const run = verifyDirectoryResponse(
				{ authority: v.authority, headers: headersFor(v), body: utf8Bytes(v.body) },
				v.keys.map(b64urlToBytes),
				v.now,
			);
			if (v.outcome !== ACCEPTED) {
				const err = await rejection(run, DirectoryResponseError);
				expect(refusalOutcome(err)).toBe(v.outcome);
				expect(err).toBeRefused(rowRefusal(v.outcome));
				return;
			}
			// A signature verifies only over the base the corpus records, so the verified set is also the
			// proof that the base was rebuilt byte for byte.
			expect([...(await run)].sort()).toEqual(v.verified_keys);
		});
	}

	test("a response signature names the authority it was served under: another host verifies nothing", async () => {
		const v = DOC_EXAMPLE;
		const verified = await verifyDirectoryResponse(
			{ authority: "evil.example", headers: headersFor(v), body: utf8Bytes(v.body) },
			v.keys.map(b64urlToBytes),
			v.now,
		);
		expect(verified.size).toBe(0);
	});
});

describe("verifyDirectoryResponse refuses a signature that does not verify", () => {
	// corrupted flips one byte of every signature the Signature header carries.
	function corrupted(v: DirectoryVector): Record<string, string> {
		const h = headersFor(v);
		const sig = h.signature as string;
		const flip = (b64: string): string => (b64.startsWith("A") ? `B${b64.slice(1)}` : `A${b64.slice(1)}`);
		return { ...h, signature: sig.replace(/:([^:]+):/g, (_m, b64: string) => `:${flip(b64)}:`) };
	}

	test("a corrupted signature verifies no key, where the documented example verifies its own", async () => {
		const v = DOC_EXAMPLE;
		const keys = v.keys.map(b64urlToBytes);
		const intact = await verifyDirectoryResponse(
			{ authority: v.authority, headers: headersFor(v), body: utf8Bytes(v.body) },
			keys,
			v.now,
		);
		expect([...intact].sort()).toEqual(v.verified_keys);
		const verified = await verifyDirectoryResponse(
			{ authority: v.authority, headers: corrupted(v), body: utf8Bytes(v.body) },
			keys,
			v.now,
		);
		expect(verified.size).toBe(0);
	});
});

describe("signDirectoryResponse reproduces the Go oracle", () => {
	// The vectors Go produced through SignDirectoryResponse unaltered. The authority a
	// signed_for_another_authority vector was signed for is not recorded, so it is not
	// replayed.
	const RESIGNED = [
		"doc_directory_example",
		"two_keys_both_signed",
		"two_keys_one_signed",
		"expired",
		"created_in_the_future",
		"key_not_listed",
	];
	for (const v of vectors.filter((x) => RESIGNED.includes(x.name))) {
		test(`${v.name}: Content-Digest, Signature-Input and Signature are byte-identical`, async ({ keys }) => {
			const signers = await Promise.all((v.signer_seeds_hex ?? []).map((seed) => signerOf(keys, seed)));
			const sig = await signDirectoryResponse(v.authority, utf8Bytes(v.body), signers, {
				created: v.created ?? 0,
				expires: v.expires ?? 0,
			});
			expect(sig).toEqual({
				contentDigest: v.content_digest,
				signatureInput: v.signature_input,
				signature: v.signature,
			});
		});
	}

	test("refuses no authority, no signer, or a window that is not positive", async ({ keys }) => {
		const signer = await signerOf(keys, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
		await expect(signDirectoryResponse("", utf8Bytes("{}"), [signer], { created: 1, expires: 2 })).rejects.toThrow(
			/authority/,
		);
		await expect(signDirectoryResponse("a.example", utf8Bytes("{}"), [], { created: 1, expires: 2 })).rejects.toThrow(
			/signer/,
		);
		await expect(
			signDirectoryResponse("a.example", utf8Bytes("{}"), [signer], { created: 2, expires: 2 }),
		).rejects.toThrow(/window/);
	});
});
