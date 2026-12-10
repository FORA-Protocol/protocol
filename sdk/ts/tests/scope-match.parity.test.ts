// Scope-matching parity (TypeScript side).
//
// sdk/ts scopeCovers/scopesCover/scopesSubset MUST give the verdicts in
// sdk/go/helpers/testdata/scope-match-vectors.json, which is written by hand
// from the protocol's segment-wise scope-matching rule
// ("Scope Matching" on the authentication page), not
// emitted by an implementation. The covers rows pin that single-scope rule; the
// cover_sets rows pin the helpers' every-scope set rule, not the profile 1.1 term rule:
//   - covers:     {granted:string, required:string, expected:boolean}
//   - cover_sets: {granted:string[], required:string[], expected:boolean};
//                 the same row also pins scopesSubset(required, granted).
import { describe } from "vitest";
import vectorsFile from "../../go/helpers/testdata/scope-match-vectors.json";
import { scopeCovers, scopesCover, scopesSubset } from "../src/scopes.ts";
import { ACCEPTED } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";

type CoverVector = { outcome: string; name: string; granted: string; required: string; expected: boolean };
type CoverSetVector = { outcome: string; name: string; granted: string[]; required: string[]; expected: boolean };
type ScopeMatchVectorsFile = { covers: CoverVector[]; cover_sets: CoverSetVector[] };

const vectors = vectorsFile as ScopeMatchVectorsFile;

describe("sdk/ts scopeCovers matches the written scope-matching rule", () => {
	test("covers vector set is non-empty", () => {
		expect(vectors.covers.length).toBeGreaterThan(0);
	});
	for (const v of vectors.covers) {
		test(`scopeCovers(${v.name}) === ${v.expected}`, () => {
			expect(scopeCovers(v.granted, v.required)).toBe(v.expected);
			expect(v.outcome).toBe(ACCEPTED);
		});
	}
});

describe("sdk/ts scopesCover and scopesSubset match the written rule", () => {
	test("cover_sets vector set is non-empty", () => {
		expect(vectors.cover_sets.length).toBeGreaterThan(0);
	});
	for (const v of vectors.cover_sets) {
		test(`scopesCover(${v.name}) === ${v.expected}`, () => {
			expect(scopesCover(v.granted, v.required)).toBe(v.expected);
			expect(scopesSubset(v.required, v.granted)).toBe(v.expected);
			expect(v.outcome).toBe(ACCEPTED);
		});
	}
});
