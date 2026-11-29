// The conformance-corpus replay helpers every TypeScript parity suite shares (ADR-002).
//
// A replay imports its corpus file by the file's own path, takes one case per row from
// cases(), which names the row by its pointer (<corpus>#<row>, rule 5), and compares
// the outcome its SDK reports (outcomeOf, rule 3) with the one expectedOutcome()
// returns for that pointer: the outcome this port's expected-failure file records for
// the row, or else the row's own (rule 6). A listed row records only an outcome, so
// the replay checks the row's other result columns only when ownResultApplies().
//
// The registry, sdk/parity/corpora.json, names each corpus's row key and this port's
// expected-failure file; this module reads both from it.

import { readFileSync } from "node:fs";
import registry from "../../parity/corpora.json";

/** The outcome of a call that did not refuse. */
export const ACCEPTED = "accepted";

/** The corpus outcome of a call that accepted, or refused for `reason`, the token the
 * SDK reported. A refusal without a token renders as "refused:", which matches no row. */
export function outcomeOf(accepted: boolean, reason?: string): string {
	return accepted ? ACCEPTED : `refused:${reason ?? ""}`;
}

/** One entry of this port's expected-failure file. */
interface ExpectedFailure {
	row: string;
	outcome: string;
	why: string;
}

const repoRoot = new URL("../../../", import.meta.url);
const expectedFailuresFile = JSON.parse(readFileSync(new URL(registry.expected_failures.ts, repoRoot), "utf8")) as {
	entries: ExpectedFailure[];
};
const expectedFailures = new Map(expectedFailuresFile.entries.map((e) => [e.row, e.outcome]));

/** A corpus id the registry lists. */
export type CorpusId = keyof typeof registry.corpora;

/** One case per row of `corpus`: the row and its pointer, read through the registry's
 * row key, so a test's title and its lookup key are one value. */
export function cases<R extends Record<string, unknown>>(
	corpus: CorpusId,
	rows: readonly R[],
): { pointer: string; row: R }[] {
	const rowKey = registry.corpora[corpus].row_key;
	return rows.map((row) => ({ pointer: `${corpus}#${String(row[rowKey])}`, row }));
}

/** The outcome a replay asserts for the row at `pointer`: the outcome this port's
 * expected-failure file records for it, or else the row's own. So a listed row fails
 * when it starts passing and when it fails differently. */
export function expectedOutcome(pointer: string, outcome: string): string {
	return expectedFailures.get(pointer) ?? outcome;
}

/** Whether the row's own result columns apply to this port: they do unless the
 * expected-failure file lists the row, whose entry records only an outcome. */
export function ownResultApplies(pointer: string): boolean {
	return !expectedFailures.has(pointer);
}
