// Replays revocation-evaluation-vectors.json: whether a resolver hands out the key a
// directory lists, for a directory that sets no revocation_url, one on its own origin
// (anchored) or one on another host (unanchored), and a list that is served or unreadable.
//
// A list that cannot be read, or one off the directory's origin even when that host serves it,
// leaves revocation unevaluated, and the Go oracle's resolvers then refuse with
// revocation_unevaluated. This SDK still applies the profile 1.0 rule to the off-origin rows,
// under which such a list names no channel; its expected failures record that. Each row drives
// this SDK's public resolver of the row's face against peers that serve the directory and, when
// the row says so, the list, and compares the token its refusal carries.

import corpus from "../../go/resolvers/testdata/revocation-evaluation-vectors.json";
import { cases, expectedOutcome } from "./harness/corpus.ts";
import { ANCHOR_MS, iso, REVOCATION_PATH, revocations, wbaDirectory } from "./harness/origin.ts";
import { faceOutcome } from "./harness/resolver-faces.ts";
import { expect, test } from "./harness/test.ts";

interface RevocationEvaluationRow {
	name: string;
	face: string;
	revocation_url: string;
	list: string;
	outcome: string;
}

test.for(
	cases("revocation-evaluation", (corpus as { vectors: RevocationEvaluationRow[] }).vectors),
)("$pointer: a resolver hands out the key as the corpus records", async ({ pointer, row }, {
	keys,
	origins,
	clock,
}) => {
	const key = await keys("revocation-evaluation");
	const origin = await origins();
	const listHost = row.revocation_url === "unanchored" ? await origins("exchange") : origin;
	const revocationUrl = row.revocation_url === "none" ? undefined : listHost.urlFor(REVOCATION_PATH);
	origin.directory(wbaDirectory([key], revocationUrl));
	if (row.list === "served") listHost.revocations(revocations(iso(ANCHOR_MS), []));

	const [got, failure] = await faceOutcome(row.face, origin, clock(ANCHOR_MS).now, key);
	expect(got, `${pointer}: ${String(failure)}`).toBe(expectedOutcome(pointer, row.outcome));
});
