// The conformance-corpus replay helpers the migrated TypeScript parity suites share (ADR-002).
//
// A replay imports its corpus file by the file's own path, takes one case per row from
// cases(), which names the row by its pointer (<corpus>#<row>, rule 5), and compares
// the outcome its SDK reports (outcomeOf, rule 3) with the one expectedOutcome()
// returns for that pointer: the outcome this port's expected-failure file records for
// the row, or else the row's own (rule 6).
//
// The registry, sdk/parity/corpora.json, names each corpus's file, list and row key, and
// this port's expected-failure file; this module reads all of them from it. cases()
// refuses a row that is not a row of the corpus the registry names, so a replay cannot
// name its rows under another corpus.

import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import registry from "../../parity/corpora.json";

/** The outcome of a call that did not refuse. */
export const ACCEPTED = "accepted";

/** The corpus outcome of a call that accepted, or refused for `reason`, the token the
 * SDK reported. A refusal without a token renders as "refused:", which matches no row. */
export function outcomeOf(accepted: boolean, reason?: string): string {
	return accepted ? ACCEPTED : `refused:${reason ?? ""}`;
}

const repoRoot = new URL("../../../", import.meta.url);

function readRepoJson(path: string): unknown {
	return JSON.parse(readFileSync(new URL(path, repoRoot), "utf8"));
}

/** Expected-failure entries: row pointer -> the outcome the port produces today. */
export type ExpectedFailures = ReadonlyMap<string, string>;

const expectedFailuresFile = readRepoJson(registry.expected_failures.ts) as {
	entries: { row: string; outcome: string }[];
};
const expectedFailures: ExpectedFailures = new Map(expectedFailuresFile.entries.map((e) => [e.row, e.outcome]));

/** A corpus id the registry lists. */
export type CorpusId = keyof typeof registry.corpora;

/** The name of a row of `corpus`: its value under the registry's row key. The one place
 * the row key is read, so the registered rows and the pointers cannot disagree on it. */
function rowName(corpus: CorpusId, row: Record<string, unknown>): string {
	return String(row[registry.corpora[corpus].row_key]);
}

/** The rows of `corpus`, read from the file and list the registry names, keyed by name. */
function registeredRows(corpus: CorpusId): Map<string, unknown> {
	const { file, list } = registry.corpora[corpus];
	const doc = readRepoJson(file) as Record<string, unknown> | Record<string, unknown>[];
	const rows = (list === "" ? doc : (doc as Record<string, unknown>)[list]) as Record<string, unknown>[];
	return new Map(rows.map((row) => [rowName(corpus, row), row]));
}

function pointerOf(corpus: CorpusId, name: string): string {
	return `${corpus}#${name}`;
}

/** One case per row of `corpus`: the row and its pointer, read through the registry's
 * row key, so a test's title and its lookup key are one value. Each row must be a row
 * of the corpus the registry names, so rows imported from another file throw here
 * instead of being named under the wrong corpus. */
export function cases<R extends Record<string, unknown>>(
	corpus: CorpusId,
	rows: readonly R[],
): { pointer: string; row: R }[] {
	const registered = registeredRows(corpus);
	return rows.map((row) => {
		const name = rowName(corpus, row);
		const pointer = pointerOf(corpus, name);
		if (!isDeepStrictEqual(registered.get(name), row)) {
			throw new Error(`${pointer} is not a row of the corpus the registry names`);
		}
		return { pointer, row };
	});
}

/** The cases of the rows of `corpus` named `names`, in that order. A name with no row
 * throws, so a test of a renamed or removed row fails instead of not being defined. */
export function namedCases<R extends Record<string, unknown>>(
	corpus: CorpusId,
	rows: readonly R[],
	names: readonly string[],
): { pointer: string; row: R }[] {
	const byPointer = new Map(cases(corpus, rows).map((c) => [c.pointer, c]));
	return names.map((name) => {
		const pointer = pointerOf(corpus, name);
		const found = byPointer.get(pointer);
		if (found === undefined) throw new Error(`${pointer} is not a row of the corpus`);
		return found;
	});
}

/** The cases() of `rows` whose `outcome` is `outcome` and for which ownResultApplies holds
 * with `entries`. A row this port lists as an expected failure is therefore left out of its
 * sign parity too. */
export function casesWithOutcome<R extends Record<string, unknown> & { outcome: string }>(
	corpus: CorpusId,
	rows: readonly R[],
	outcome: string,
	entries: ExpectedFailures = expectedFailures,
): { pointer: string; row: R }[] {
	return cases(corpus, rows).filter(
		({ pointer, row }) => row.outcome === outcome && ownResultApplies(pointer, entries),
	);
}

/** The outcome a replay asserts for the row at `pointer`: the outcome the expected-failure
 * `entries` record for it, or else the row's own. So a listed row fails when it starts
 * passing and when it fails differently. `entries` defaults to this port's file. */
export function expectedOutcome(
	pointer: string,
	outcome: string,
	entries: ExpectedFailures = expectedFailures,
): string {
	return entries.get(pointer) ?? outcome;
}

/** Whether the row's own result columns apply: they do unless the expected-failure
 * `entries` list the row, whose entry records only an outcome. `entries` defaults to
 * this port's file. */
export function ownResultApplies(pointer: string, entries: ExpectedFailures = expectedFailures): boolean {
	return !entries.has(pointer);
}
