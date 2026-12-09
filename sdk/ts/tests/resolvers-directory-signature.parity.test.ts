// Replays directory-signature-vectors.json: whether a resolver hands out the key a directory
// lists when the directory's response carries no response signature (unsigned); one signed by
// the listed key for a window that ended an hour before the resolver's clock
// (stale_signature); one signed by the listed key for another authority, so it does not verify
// (invalid_signature); or when the directory lists a second key, which signed the response,
// and the key resolved did not (signed_by_other_key). A verifier does not check a directory's
// response signature, so each row resolves. Each row drives this SDK's public resolver of the
// row's face against a peer that serves the directory, and compares the outcome.

import corpus from "../../go/resolvers/testdata/directory-signature-vectors.json";
import { encodeBase64Url } from "../src/base64url.ts";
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

/** Serves the directory `response` names and returns the key a resolver must hand out. */
async function serve(response: string, origin: Origin, keys: (name: string) => Promise<KeyPair>): Promise<KeyPair> {
	const key = await keys("directory-signature");
	switch (response) {
		case "unsigned":
			origin.directory(wbaDirectory([key]), []);
			return key;
		case "stale_signature":
			origin.directory(wbaDirectory([key]), undefined, STALE);
			return key;
		case "invalid_signature": {
			const body = JSON.stringify(wbaDirectory([key]));
			origin.directory(Answer.bytes(body, 200, await signedDirectoryHeaders(OTHER_AUTHORITY, body)));
			return key;
		}
		case "signed_by_other_key": {
			// The key resolved signs nothing and is listed first, so the offer face, which takes
			// the first active key, resolves it too.
			const other = await keys("directory-signature-unsigned");
			origin.directory(wbaDirectory([other, key]), [encodeBase64Url(key.pub)]);
			return other;
		}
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
	const key = await serve(row.response, origin, keys);

	const [got, failure] = await faceOutcome(row.face, origin, clock(ANCHOR_MS).now, key);
	expect(got, `${pointer}: ${String(failure)}`).toBe(expectedOutcome(pointer, row.outcome));
});
