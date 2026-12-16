// Replays directory-signature-vectors.json: whether a resolver hands out the key a directory
// lists when the directory's response carries no response signature (unsigned); one signed by
// the listed key for a window that ended an hour before the resolver's clock
// (stale_signature); one signed by the listed key for another authority, so it does not verify
// (invalid_signature); or when the directory lists a second key, which signed the response,
// and the key resolved did not (signed_by_other_key). A verifier does not check a directory's
// response signature, so each row resolves. Each row drives this SDK's public resolver of the
// row's face against a peer that serves the directory, and compares the outcome. Before it
// resolves, it checks with verifyDirectoryResponse that the served response carries the fault the
// row names, so a harness that stopped signing, or signed for the authority it serves under, fails
// the row.

import corpus from "../../go/resolvers/testdata/directory-signature-vectors.json";
import { type DirectoryResponse, verifyDirectoryResponse } from "../core/directory-response.ts";
import { encodeBase64Url, utf8Bytes } from "../src/base64url.ts";
import { Answer } from "./harness/answers.ts";
import { cases, expectedOutcome } from "./harness/corpus.ts";
import type { KeyPair } from "./harness/keys.ts";
import { ANCHOR_MS, HOUR_MS, type Origin, signedDirectoryHeaders, wbaDirectory } from "./harness/origin.ts";
import { faceOutcome } from "./harness/resolver-faces.ts";
import { expect, test } from "./harness/test.ts";

interface DirectorySignatureRow {
	name: string;
	face: string;
	response: string;
	outcome: string;
}

const STALE = { created: (ANCHOR_MS - 2 * HOUR_MS) / 1000, expires: (ANCHOR_MS - HOUR_MS) / 1000 };

/** The authority an invalid response signature is made for: not the one it is served under. */
const OTHER_AUTHORITY = "elsewhere.example";

/** A directory a row serves: the listed key that signs its response (signer), the key a resolver
 * must hand out (resolved), the keys it lists, and the response as served. */
interface Served {
	signer: KeyPair;
	resolved: KeyPair;
	listed: Uint8Array<ArrayBuffer>[];
	response: DirectoryResponse;
}

/** Serves the directory `response` names, under the origin's authority. */
async function serve(response: string, origin: Origin, keys: (name: string) => Promise<KeyPair>): Promise<Served> {
	const signer = await keys("directory-signature");
	let resolved = signer;
	let authority = origin.host;
	let signedBy: string[] | undefined;
	let window: typeof STALE | undefined;
	switch (response) {
		case "unsigned":
			signedBy = [];
			break;
		case "stale_signature":
			window = STALE;
			break;
		case "invalid_signature":
			authority = OTHER_AUTHORITY;
			break;
		case "signed_by_other_key":
			// The key resolved signs nothing and is listed first, so the offer face, which takes
			// the first active key, resolves it too.
			resolved = await keys("directory-signature-unsigned");
			signedBy = [encodeBase64Url(signer.pub)];
			break;
		default:
			throw new Error(`response ${response} is none the corpus defines`);
	}
	const listedKeys = resolved === signer ? [signer] : [resolved, signer];
	const body = JSON.stringify(wbaDirectory(listedKeys));
	const headers = await signedDirectoryHeaders(authority, body, signedBy, window);
	origin.directory(Answer.bytes(body, 200, headers));
	return {
		signer,
		resolved,
		listed: listedKeys.map((k) => k.pub),
		response: { authority: origin.host, headers, body: utf8Bytes(body) },
	};
}

/** The thumbprints of the listed keys whose response signature verifies for `authority` at
 * `ms`, as verifyDirectoryResponse judges it. */
function signedBy(served: Served, authority: string, ms: number): Promise<Set<string>> {
	return verifyDirectoryResponse({ ...served.response, authority }, served.listed, ms / 1000);
}

/** Fails the test unless the served response carries the fault `response` names, at the row's
 * clock: no response signature at all; a signature by the signer that verifies only at an
 * instant inside its window, which ended before the clock; one by the signer that verifies only
 * for another authority; or one by the signer and none by the key resolved. */
async function expectFault(response: string, served: Served): Promise<void> {
	const { authority } = served.response;
	const byKey = served.signer.thumbprint;
	switch (response) {
		case "unsigned":
			await expect(signedBy(served, authority, ANCHOR_MS)).rejects.toBeRefused("unsigned");
			return;
		case "stale_signature":
			expect([...(await signedBy(served, authority, ANCHOR_MS))]).toEqual([]);
			expect([...(await signedBy(served, authority, ANCHOR_MS - 1.5 * HOUR_MS))]).toEqual([byKey]);
			return;
		case "invalid_signature":
			expect([...(await signedBy(served, authority, ANCHOR_MS))]).toEqual([]);
			expect([...(await signedBy(served, OTHER_AUTHORITY, ANCHOR_MS))]).toEqual([byKey]);
			return;
		case "signed_by_other_key":
			expect(served.resolved.thumbprint).not.toBe(byKey);
			expect([...(await signedBy(served, authority, ANCHOR_MS))]).toEqual([byKey]);
			return;
		default:
			throw new Error(`response ${response} is none the corpus defines`);
	}
}

test.for(
	cases("directory-signature", (corpus as { vectors: DirectorySignatureRow[] }).vectors),
)("$pointer: a resolver hands out the key as the corpus records", async ({ pointer, row }, {
	keys,
	origins,
	clock,
}) => {
	const origin = await origins();
	const served = await serve(row.response, origin, keys);
	await expectFault(row.response, served);

	const [got, failure] = await faceOutcome(row.face, origin, clock(ANCHOR_MS).now, served.resolved);
	expect(got, `${pointer}: ${String(failure)}`).toBe(expectedOutcome(pointer, row.outcome));
});
