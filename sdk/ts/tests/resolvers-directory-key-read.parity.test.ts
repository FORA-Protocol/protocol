// Replays directory-key-read-vectors.json: whether a resolver hands out the valid key a key
// directory lists when the directory, served as is, has one fault: another key listed first
// whose x is a number (mistyped_key_beside_valid) or that encodes a point of low order
// (low_order_key_beside_valid); a keys member that is the valid key itself rather than an array
// (keys_not_array); or a revocation_url that is a number (mistyped_revocation_url). Each key is
// decided on its own, so the valid key resolves beside a bad one, and a body that is not a key
// set is a discovery failure, reported as document_unavailable. Each row serves the row's
// directory from a peer and resolves the valid key, the cast's directory-key-read key whose x the
// row records as resolved, through this SDK's public resolver of the row's face, and compares
// the outcome.

import corpus from "../../go/resolvers/testdata/directory-key-read-vectors.json";
import { WBA_DIRECTORY_MEDIA_TYPE } from "../resolvers/index.ts";
import { encodeBase64Url } from "../src/base64url.ts";
import { Answer } from "./harness/answers.ts";
import { cases, expectedOutcome } from "./harness/corpus.ts";
import { ANCHOR_MS } from "./harness/origin.ts";
import { faceOutcome } from "./harness/resolver-faces.ts";
import { expect, test } from "./harness/test.ts";

interface DirectoryKeyReadRow {
	name: string;
	face: string;
	directory: Record<string, unknown>;
	resolved: string;
	outcome: string;
}

test.for(
	cases("directory-key-read", (corpus as { vectors: DirectoryKeyReadRow[] }).vectors),
)("$pointer: a resolver decides each key of the directory on its own", async ({ pointer, row }, {
	keys,
	origins,
	clock,
}) => {
	const valid = await keys("directory-key-read");
	expect(encodeBase64Url(valid.pub), pointer).toBe(row.resolved);
	const origin = await origins();
	origin.directory(Answer.json(row.directory, 200, [["content-type", WBA_DIRECTORY_MEDIA_TYPE]]));

	const [got, failure] = await faceOutcome(row.face, origin, clock(ANCHOR_MS).now, valid);
	expect(got, `${pointer}: ${String(failure)}`).toBe(expectedOutcome(pointer, row.outcome));
});
