// Replays directory-signature-vectors.json: whether a resolver hands out the key a directory
// lists when the directory's response carries no response signature (unsigned), or one signed
// by the listed key for a window that ended an hour before the resolver's clock
// (stale_signature). A verifier does not check a directory's response signature, so each row
// resolves. Each row drives this SDK's public resolver of the row's face against a peer that
// serves the directory, and compares the outcome.

import corpus from "../../go/resolvers/testdata/directory-signature-vectors.json";
import { WBA_DIRECTORY_PATH } from "../resolvers/index.ts";
import { Answer } from "./harness/answers.ts";
import { cases, expectedOutcome } from "./harness/corpus.ts";
import { ANCHOR_MS, HOUR_MS, signedDirectoryHeaders, wbaDirectory } from "./harness/origin.ts";
import { faceOutcome } from "./harness/resolver-faces.ts";
import { expect, test } from "./harness/test.ts";

interface DirectorySignatureRow {
	name: string;
	face: string;
	response: string;
	outcome: string;
}

const STALE = { created: (ANCHOR_MS - 2 * HOUR_MS) / 1000, expires: (ANCHOR_MS - HOUR_MS) / 1000 };

test.for(
	cases("directory-signature", (corpus as { vectors: DirectorySignatureRow[] }).vectors),
)("$pointer: a resolver hands out the key as the corpus records", async ({ pointer, row }, {
	keys,
	origins,
	clock,
	ownClient,
}) => {
	const key = await keys("directory-signature");
	const origin = await origins();
	const body = JSON.stringify(wbaDirectory([key]));
	// unsigned: no listed key signs; stale_signature: every listed key signs, for STALE.
	const signedBy = row.response === "unsigned" ? [] : undefined;
	origin.route(WBA_DIRECTORY_PATH, async (req) =>
		Answer.bytes(body, 200, await signedDirectoryHeaders(req.header("host") ?? origin.host, body, signedBy, STALE)),
	);

	const got = await faceOutcome(row.face, origin, { ...ownClient(origin), now: clock(ANCHOR_MS).now }, key);
	expect(got, pointer).toBe(expectedOutcome(pointer, row.outcome));
});
