// Audience parity (TypeScript side): isBareDomain and checkAudience mirror the
// Go oracle (helpers/hosts.go, helpers/audience.go).
//
// Mirrors the Python sibling sdk/python/tests/test_audience_parity.py.
//
// The shared vectors at sdk/go/helpers/testdata/audience-vectors.json carry the
// bare-domain rule ITSELF (pattern + length bound) beside the case lists, so
// this suite asserts the constants too: a port that quietly kept its own copy of
// the pattern would otherwise pass every case that copy happens to agree on.
//
// The identity fault is a THROW here and a (verdict, error) pair in Go, so the corpus
// records it as the outcome `refused:invalid_identity`, the token the thrown RefusalError
// carries, and every other row's outcome is the verdict the call returns.
import { describe } from "vitest";
import vectorsFile from "../../go/helpers/testdata/audience-vectors.json";
import { bareDomainPattern, checkAudience, isBareDomain, maxBareDomainLen } from "../src/hosts.ts";
import { ACCEPTED, outcomeOf, refusalOutcome, rows } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";

type AudienceVector = (typeof vectorsFile.audience)[number];
type BareDomainVector = (typeof vectorsFile.bare_domain)[number];

const audienceCases = rows<AudienceVector>("audience.audience");
const bareCases = rows<BareDomainVector>("audience.bare_domain");

/** The outcome of checkAudience for the row: the verdict it returns, or the token it throws. */
function audienceOutcome(v: AudienceVector): string {
	try {
		const verdict = checkAudience(v.self, ...v.claimed);
		return outcomeOf(verdict === "accepted", verdict);
	} catch (err) {
		return refusalOutcome(err);
	}
}

// The two partitions matter on their own: a corpus that lost every identity-fault row would
// leave the throw contract untested while this file reported green.
const identityFaults = audienceCases.filter(({ row }) => row.outcome === "refused:invalid_identity");
const requestCases = audienceCases.filter(({ row }) => row.outcome !== "refused:invalid_identity");

describe("sdk/ts bare-domain + audience faces match the sdk/go oracle vectors", () => {
	test("audience vector sets are non-empty", () => {
		expect(bareCases.length).toBeGreaterThan(0);
		expect(audienceCases.length).toBeGreaterThan(0);
		expect(identityFaults.length).toBeGreaterThan(0);
		expect(requestCases.length).toBeGreaterThan(0);
	});

	// The rule is one definition or it is nothing.
	test("carries the same bare-domain rule as the oracle", () => {
		expect(bareDomainPattern).toBe(vectorsFile.bare_domain_pattern);
		expect(maxBareDomainLen).toBe(vectorsFile.bare_domain_max_len);
	});

	test.for(bareCases)("$pointer: isBareDomain is the row's bare", ({ row }) => {
		expect(isBareDomain(row.value)).toBe(row.bare);
		// The predicate answers; it never refuses.
		expect(row.outcome).toBe(ACCEPTED);
	});

	test.for(audienceCases)("$pointer: checkAudience reports the row's outcome", ({ pointer, row }) => {
		expect(audienceOutcome(row), pointer).toBe(row.outcome);
	});
});
