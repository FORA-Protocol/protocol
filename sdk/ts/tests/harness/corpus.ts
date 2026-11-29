// What a corpus replay compares with (ADR-002): the outcome of a call in the one corpus
// format, the outcome this port's expected-failure file records for a row, the typed
// reason an error-detail row records, and lookups over a corpus's rows.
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
import { type ErrorDetail, REASON_FIELDS, reason } from "@fora-protocol/sdk-l1/errordetail";
import { expect } from "vitest";
import registry from "../../../parity/corpora.json";

/** The outcome of a call that did not refuse. */
export const ACCEPTED = "accepted";

/** The corpus outcome of a call that accepted, or refused for `reason`, the token the
 * SDK reported. A refusal without a token renders as "refused:", which matches no row. */
export function outcomeOf(accepted: boolean, reason?: string): string {
	return accepted ? ACCEPTED : `refused:${reason ?? ""}`;
}

const repoRoot = new URL("../../../../", import.meta.url);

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

/** The rows of `corpus`, read from the file and list the registry names, keyed by its row key. */
function registeredRows(corpus: CorpusId): Map<string, unknown> {
	const { file, list, row_key: rowKey } = registry.corpora[corpus];
	const doc = readRepoJson(file) as Record<string, unknown> | Record<string, unknown>[];
	const rows = (list === "" ? doc : (doc as Record<string, unknown>)[list]) as Record<string, unknown>[];
	return new Map(rows.map((row) => [String(row[rowKey]), row]));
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
	const rowKey = registry.corpora[corpus].row_key;
	const registered = registeredRows(corpus);
	return rows.map((row) => {
		const name = String(row[rowKey]);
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

/** The row named `name`; throws when the corpus has none. */
export function rowNamed<T extends { name: string }>(rows: readonly T[], name: string): T {
	const row = rows.find((r) => r.name === name);
	if (row === undefined) throw new Error(`missing vector ${name}`);
	return row;
}

/** The labels in `required` that no row carries. */
export function missingLabels(rows: readonly { label: string }[], required: readonly string[]): string[] {
	const labels = new Set(rows.map((r) => r.label));
	return required.filter((l) => !labels.has(l));
}

/** A row of error-detail-vectors.json. */
export type ErrorDetailVector = {
	name: string;
	domain: string;
	message: string;
	metadata: Record<string, string> | null;
	reason_field: string;
	reason_enum: string;
	field_errors: { path: string; error: string }[] | null;
	wire_json: unknown;
};
export type ErrorDetailVectorsFile = { canonicalization: string; vectors: ErrorDetailVector[] };

/** Exactly the row's `reason_field` member of `detail` is populated, and its typed
 * reason is the row's `reason_enum`. */
export function expectRecordedReason(detail: ErrorDetail, row: { reason_field: string; reason_enum: string }): void {
	const record = detail as Record<string, unknown>;
	expect(REASON_FIELDS.filter((f) => record[f] != null)).toEqual([row.reason_field]);
	const got = reason(detail);
	expect(got).not.toBeNull();
	expect(got?.field).toBe(row.reason_field);
	expect(got?.value).toBe(row.reason_enum);
}
