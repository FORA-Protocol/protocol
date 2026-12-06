// Host-rule parity (TypeScript side): hostOf, isBareHost and hostAnchored mirror
// the Go oracle (helpers/hosts.go).
//
// Mirrors the Python sibling sdk/python/tests/test_host_rule_parity.py.
//
// These three decide where a signed call is allowed to go, from values a network
// party supplied, so they are corpus-locked rather than asserted three times. The
// corpus is doing more work here than a port might expect: the platform URL
// parsers disagree about what a reference even IS before any of this code runs.
// WHATWG's `new URL` folds a scheme's default port away at parse time — earlier
// than the rule decides which scheme is in play — and strips control characters
// the oracle refuses outright. A port built on it passes the ordinary cases and
// fails the crossings, which is exactly what the crossings are here for.
//
// A reference the oracle cannot read is an ERROR there and a THROW here, so the corpus
// records it as the outcome `refused:invalid_host`, the token the thrown RefusalError
// carries. Without it a port could answer "not anchored" where the oracle says "not a
// reference" and still look green.
import { describe } from "vitest";
import type vectorsFile from "../../go/helpers/testdata/host-rule-vectors.json";
import { hostAnchored, hostOf, isBareHost } from "../src/hosts.ts";
import { ACCEPTED, refusalOutcome, rows } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";

type HostOfVector = (typeof vectorsFile.host_of)[number];
type IsBareHostVector = (typeof vectorsFile.is_bare_host)[number];
type HostAnchoredVector = (typeof vectorsFile.host_anchored)[number];

const hostOfCases = rows<HostOfVector>("host-rule.host_of");
const bareHostCases = rows<IsBareHostVector>("host-rule.is_bare_host");
const anchoredCases = rows<HostAnchoredVector>("host-rule.host_anchored");

const INVALID_HOST = "refused:invalid_host";

/** The outcome of `face`: what it refused with, or accepted when it returned. */
function outcomeOfFace(face: () => unknown): string {
	try {
		face();
		return ACCEPTED;
	} catch (err) {
		return refusalOutcome(err);
	}
}

// Partitioned by outcome. The partitions matter on their own: a corpus that lost every
// unreadable-reference row would leave the refusal contract untested while this file
// reported green.
const refused = (cs: readonly { row: { outcome: string } }[]) => cs.filter(({ row }) => row.outcome === INVALID_HOST);
const answered = (cs: readonly { row: { outcome: string } }[]) => cs.filter(({ row }) => row.outcome === ACCEPTED);

describe("sdk/ts host predicates match the sdk/go oracle vectors", () => {
	test("every partition of the corpus is non-empty", () => {
		for (const cs of [hostOfCases, bareHostCases, anchoredCases]) {
			expect(refused(cs).length).toBeGreaterThan(0);
			expect(answered(cs).length).toBeGreaterThan(0);
		}
	});

	test.for(hostOfCases)("$pointer: hostOf reports the row's outcome and host", ({ row }) => {
		expect(outcomeOfFace(() => hostOf(row.ref))).toBe(row.outcome);
		if (row.outcome === ACCEPTED) expect(hostOf(row.ref)).toBe(row.host);
	});

	test.for(bareHostCases)("$pointer: isBareHost reports the row's outcome and bare", ({ row }) => {
		expect(outcomeOfFace(() => isBareHost(row.ref))).toBe(row.outcome);
		if (row.outcome === ACCEPTED) expect(isBareHost(row.ref)).toBe(row.bare);
	});

	test.for(anchoredCases)("$pointer: hostAnchored reports the row's outcome and anchored", ({ row }) => {
		expect(outcomeOfFace(() => hostAnchored(row.anchor, row.candidate))).toBe(row.outcome);
		if (row.outcome === ACCEPTED) expect(hostAnchored(row.anchor, row.candidate)).toBe(row.anchored);
	});
});
