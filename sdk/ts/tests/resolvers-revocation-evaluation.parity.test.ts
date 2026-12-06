// Replays revocation-evaluation-vectors.json: whether a resolver hands out the key a
// directory lists, for a directory that sets no revocation_url, one on its own host
// (anchored) or one on another host (unanchored), and a list that is served or unreadable.
//
// An anchored list that cannot be read leaves revocation unevaluated, and the resolvers then
// refuse with revocation_unevaluated; an unanchored one names no channel. Each row drives this
// SDK's public resolver of the row's face against peers that serve the directory and, when the
// row says so, the list, and compares the token its refusal carries.

import corpus from "../../go/resolvers/testdata/revocation-evaluation-vectors.json";
import { createCachedOfferKeyResolver, createWBAKeyResolver } from "../resolvers/index.ts";
import { rejection } from "./harness/client.ts";
import { ACCEPTED, cases, expectedOutcome, refusalOutcome } from "./harness/corpus.ts";
import { ANCHOR_MS, iso, REVOCATION_PATH, revocations, wbaDirectory } from "./harness/origin.ts";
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
	ownClient,
}) => {
	const key = await keys("revocation-evaluation");
	const origin = await origins();
	const listHost = row.revocation_url === "unanchored" ? await origins("exchange") : origin;
	const revocationUrl = row.revocation_url === "none" ? undefined : listHost.urlFor(REVOCATION_PATH);
	origin.directory(wbaDirectory([key], revocationUrl));
	if (row.list === "served") listHost.revocations(revocations(iso(ANCHOR_MS), []));

	const now = clock(ANCHOR_MS).now;
	const { fetch } = ownClient(origin);
	const handedOut =
		row.face === "wba_key_resolver"
			? createWBAKeyResolver({ fetch, now }).resolve(key.thumbprint, origin.url)
			: createCachedOfferKeyResolver({ fetch, now }).resolve(origin.host);

	// A key handed out is the row accepted; a refusal is read by the token it carries.
	const err = await rejection(handedOut);
	if (err === undefined) expect(await handedOut, `${pointer}: no key was handed out`).toBeDefined();
	const got = err === undefined ? ACCEPTED : refusalOutcome(err);
	expect(got, pointer).toBe(expectedOutcome(pointer, row.outcome));
});
