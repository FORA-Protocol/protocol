// Replays revocation-evaluation-vectors.json: whether a resolver hands out the key a
// directory lists, for a directory that sets no revocation_url, one on its own origin
// (anchored) or one on another host (unanchored), and a list that is served, unreadable, or
// served naming the key and then replaced by a list that names nothing, one of the two without
// as_of, which the resolver reads two hours on (as_of is optional, so a list replaces the one
// held whenever either carries none, and the key resolves).
//
// A list that cannot be read, or one off the directory's origin even when that host serves it,
// leaves revocation unevaluated, and the Go oracle's resolvers then refuse with
// revocation_unevaluated. This SDK still applies the profile 1.0 rule to the off-origin rows,
// under which such a list names no channel; its expected failures record that. Each row drives
// this SDK's public resolver of the row's face against peers that serve the directory and, when
// the row says so, the list, and compares the token its refusal carries.

import corpus from "../../go/resolvers/testdata/revocation-evaluation-vectors.json";
import { KeyRevoked } from "../resolvers/index.ts";
import { cases, expectedOutcome } from "./harness/corpus.ts";
import { ANCHOR_MS, HOUR_MS, iso, longJwk, REVOCATION_PATH, revocations, wbaDirectory } from "./harness/origin.ts";
import { faceOutcome, faceResolver, faceVerdict } from "./harness/resolver-faces.ts";
import { expect, test } from "./harness/test.ts";

type List = (thumbprint: string) => Record<string, unknown>;

// The two lists a row that replaces its list serves, in order: the first names the key, the
// second names nothing, and one of them carries no as_of.
const LISTS: Record<string, readonly [List, List]> = {
	replaced_without_as_of: [(tp) => revocations(iso(ANCHOR_MS), [tp]), () => ({})],
	as_of_after_none: [(tp) => ({ revoked: [tp] }), () => revocations(iso(ANCHOR_MS), [])],
};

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
	// The key stays valid long after ANCHOR, so a row that reads the directory again later
	// still finds it active.
	origin.directory(wbaDirectory([key], revocationUrl, longJwk));
	if (row.list === "served") listHost.revocations(revocations(iso(ANCHOR_MS), []));
	const at = clock(ANCHOR_MS);
	const lists = LISTS[row.list];
	if (lists === undefined) {
		const [got, failure] = await faceOutcome(row.face, origin, at.now, key);
		expect(got, `${pointer}: ${String(failure)}`).toBe(expectedOutcome(pointer, row.outcome));
		return;
	}

	const [first, second] = lists;
	listHost.revocations(first(key.thumbprint));
	const resolve = faceResolver(row.face, origin, at.now, key);
	// A refusal, or an answer of no key, hands nothing out.
	const refusal = await resolve().then(
		(handedOut) => {
			expect(handedOut, `${pointer}: the first list names the key`).not.toEqual(key.pub);
			return undefined;
		},
		(err: unknown) => err,
	);
	if (row.face === "wba_key_resolver") expect(refusal, pointer).toBeInstanceOf(KeyRevoked);
	expect(listHost.hits(REVOCATION_PATH), `${pointer}: the first list was read`).toBe(1);
	listHost.revocations(second(key.thumbprint));
	// Past every resolver's cache lifetime, so the next resolve reads the directory and its
	// list again.
	at.advance(2 * HOUR_MS);
	const [got, failure] = await faceVerdict(row.face, key, resolve);
	expect(listHost.hits(REVOCATION_PATH), `${pointer}: the second list was read`).toBe(2);
	expect(got, `${pointer}: ${String(failure)}`).toBe(expectedOutcome(pointer, row.outcome));
});
