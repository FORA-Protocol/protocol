// What a corpus replay compares with (ADR-002), read through the registry, sdk/parity/corpora.json.

import { isDeepStrictEqual } from "node:util";
import { type ErrorDetail, REASON_FIELDS, reason } from "@fora-protocol/sdk-l1/errordetail";
import { expect } from "vitest";
import registry from "../../../parity/corpora.json";
import { repoJson } from "./paths.ts";

/** The outcome of a call that did not refuse. */
export const ACCEPTED = "accepted";

/** The corpus outcome of a call that accepted, or refused for `reason`, the token the
 * SDK reported. A refusal without a token renders as "refused:", which matches no row. */
export function outcomeOf(accepted: boolean, reason?: string): string {
	return accepted ? ACCEPTED : `refused:${reason ?? ""}`;
}

/** rowRefusal is the refusal token a corpus row's outcome records: "" for "accepted",
 * the token for "refused:<token>". ADR-002 holds the format. */
export function rowRefusal(outcome: string): string {
	if (outcome === ACCEPTED) return "";
	const token = outcome.slice("refused:".length);
	if (!outcome.startsWith("refused:") || token === "") {
		throw new Error(`outcome ${outcome} is neither accepted nor refused:<token>`);
	}
	return token;
}

/** Expected-failure entries: row pointer -> the outcome the port produces today. */
export type ExpectedFailures = ReadonlyMap<string, string>;

const expectedFailuresFile = repoJson(registry.expected_failures.ts) as {
	entries: { row: string; outcome: string }[];
};
const expectedFailures: ExpectedFailures = new Map(expectedFailuresFile.entries.map((e) => [e.row, e.outcome]));

/** A corpus id the registry lists. */
export type CorpusId = keyof typeof registry.corpora;

/** The name of a row of `corpus`: its value under the registry's row key. The one place
 * the row key is read, so the registered rows and the pointers cannot disagree on it. */
function rowName(corpus: CorpusId, row: object): string {
	return String((row as Record<string, unknown>)[registry.corpora[corpus].row_key]);
}

/** The rows of `corpus`, read from the file and list the registry names, keyed by name. */
function registeredRows(corpus: CorpusId): Map<string, unknown> {
	const { file, list } = registry.corpora[corpus];
	const doc = repoJson(file) as Record<string, unknown> | Record<string, unknown>[];
	const rows = (list === "" ? doc : (doc as Record<string, unknown>)[list]) as Record<string, unknown>[];
	return new Map(rows.map((row) => [rowName(corpus, row), row]));
}

/** A row of a corpus and its pointer, <corpus>#<row>. */
export type Case<R> = { pointer: string; row: R };

function pointerOf(corpus: CorpusId, name: string): string {
	return `${corpus}#${name}`;
}

/** Every row of `corpus`, read through the registry, as the cases `test.for(rows("id"))` runs:
 * each row with its pointer, <corpus>#<row>, which a test titles itself with ("$pointer"). */
export function rows<R extends object = Record<string, unknown>>(corpus: CorpusId): Case<R>[] {
	return [...registeredRows(corpus)].map(([name, row]) => ({ pointer: pointerOf(corpus, name), row: row as R }));
}

/** One case per row of `corpus`: the row and its pointer, read through the registry's
 * row key, so a test's title and its lookup key are one value. Each row must be a row
 * of the corpus the registry names, so rows imported from another file throw here
 * instead of being named under the wrong corpus. */
export function cases<R extends object>(corpus: CorpusId, rows: readonly R[]): Case<R>[] {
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

/** The cases of the rows of `corpus` named `names`, in that order, one per name. A name
 * with no row throws, so a test of a renamed or removed row fails instead of not being
 * defined. */
export function namedCases<R extends object, const N extends readonly string[]>(
	corpus: CorpusId,
	rows: readonly R[],
	names: N,
): { -readonly [K in keyof N]: Case<R> } {
	const byPointer = new Map(cases(corpus, rows).map((c) => [c.pointer, c]));
	return names.map((name) => {
		const pointer = pointerOf(corpus, name);
		const found = byPointer.get(pointer);
		if (found === undefined) throw new Error(`${pointer} is not a row of the corpus`);
		return found;
	}) as { -readonly [K in keyof N]: Case<R> };
}

/** The cases() of `rows` whose `outcome` is `outcome` and for which ownResultApplies holds
 * with `entries`. A row this port lists as an expected failure is therefore left out of its
 * sign parity too. */
export function casesWithOutcome<R extends { outcome: string }>(
	corpus: CorpusId,
	rows: readonly R[],
	outcome: string,
	entries: ExpectedFailures = expectedFailures,
): Case<R>[] {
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
 * reason is the row's `reason_enum`; for a row whose `reason_field` is empty, no member
 * is populated and `detail` has no typed reason. */
export function expectRecordedReason(detail: ErrorDetail, row: { reason_field: string; reason_enum: string }): void {
	const record = detail as Record<string, unknown>;
	const got = reason(detail);
	if (row.reason_field === "") {
		expect(REASON_FIELDS.filter((f) => record[f] != null)).toEqual([]);
		expect(got).toBeNull();
		return;
	}
	expect(REASON_FIELDS.filter((f) => record[f] != null)).toEqual([row.reason_field]);
	expect(got).not.toBeNull();
	expect(got?.field).toBe(row.reason_field);
	expect(got?.value).toBe(row.reason_enum);
}
