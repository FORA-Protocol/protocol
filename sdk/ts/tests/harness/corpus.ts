// What a corpus replay compares with (ADR-002), read through the registry, sdk/parity/corpora.json.

import { isDeepStrictEqual } from "node:util";
import type { ForaCallError } from "@fora-protocol/sdk-l1/client";
import { parseDiscoveryHint } from "@fora-protocol/sdk-l1/discovery-hint";
import { type ErrorDetail, REASON_FIELDS, reason } from "@fora-protocol/sdk-l1/errordetail";
import { refusalReason } from "@fora-protocol/sdk-l1/refusal";
import { expect } from "vitest";
import refusalHeaderFile from "../../../go/connect/testdata/refusal-header-vectors.json";
import synthesizedDetailFile from "../../../go/connect/testdata/synthesized-detail-vectors.json";
import multisigVectors from "../../../go/helpers/testdata/multisig-chain-vectors.json";
import addressVectorsFile from "../../../go/resolvers/testdata/ssrf-address-vectors.json";
import redirectSchemeVectorsFile from "../../../go/resolvers/testdata/ssrf-redirect-scheme-vectors.json";
import redirectVectorsFile from "../../../go/resolvers/testdata/ssrf-redirect-vectors.json";
import schemeVectorsFile from "../../../go/resolvers/testdata/ssrf-scheme-vectors.json";
import registry from "../../../parity/corpora.json";
import { Answer } from "./answers.ts";
import { repoJson } from "./paths.ts";
import type { MultisigChainVector } from "./requests.ts";

/** The outcome of a call that did not refuse. */
export const ACCEPTED = "accepted";

/** The corpus outcome of a call that accepted, or refused for `reason`, the token the
 * SDK reported. A refusal without a token renders as "refused:", which matches no row. */
export function outcomeOf(accepted: boolean, reason?: string): string {
	return accepted ? ACCEPTED : `refused:${reason ?? ""}`;
}

/** The corpus outcome of a call that ended in `err`: "refused:<token>" with the token
 * refusalReason reads from its cause chain, or "accepted" when the chain carries none (a
 * call that did not throw passes undefined). */
export function refusalOutcome(err: unknown): string {
	const token = refusalReason(err);
	return outcomeOf(token === "", token);
}

/** The corpus outcome of `run`: "accepted" when it returns, else "refused:<token>" with the token
 * of what it threw. */
export function runOutcome(run: () => unknown): string {
	try {
		run();
		return ACCEPTED;
	} catch (err) {
		return refusalOutcome(err);
	}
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

/** `rows`, each checked to be a row of the corpus the registry names for `corpus`, as cases
 * checks it. */
function registryRows<R extends object>(corpus: CorpusId, rows: readonly R[]): R[] {
	return cases(corpus, rows).map(({ row }) => row);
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

/** The rows of multisig-chain-vectors.json. */
export const multisigChainVectors = (multisigVectors as { vectors: MultisigChainVector[] }).vectors;

/** The row of multisig-chain-vectors.json named `name`; a name with no row throws. */
export function multisigChainRow(name: string): MultisigChainVector {
	return namedCases("multisig-chain", multisigChainVectors, [name])[0].row;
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
	outcome: string;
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

/** A row of the shared address corpus (ssrf-address-vectors.json, which the Go oracle
 * emits): a resolved address and the guard's outcome for it. */
export interface AddressRow {
	name: string;
	addr: string;
	/** The outcome the row records. */
	outcome: string;
}

/** A refused row of the shared address corpus. */
export interface ReservedRow extends AddressRow {
	/** The outcome this port's expected-failure file lists for the row, or undefined when
	 * the port meets the row. */
	expected: string | undefined;
}

/** Every row of the shared address corpus, with its pointer. */
const addressCases: readonly Case<AddressRow>[] = cases("ssrf-address", addressVectorsFile.vectors);

/** Every accepted row of the shared address corpus, with its pointer: a public address a
 * guarded fetch would dial, so it is replayed at the classifier. */
export const ACCEPTED_ROWS: readonly Case<AddressRow>[] = addressCases.filter(({ row }) => row.outcome === ACCEPTED);

/** Every refused row of the shared address corpus. */
export const RESERVED_ROWS: readonly ReservedRow[] = addressCases
	.filter(({ row }) => row.outcome !== ACCEPTED)
	.map(({ pointer, row }) => ({
		...row,
		expected: ownResultApplies(pointer) ? undefined : expectedOutcome(pointer, row.outcome),
	}));

/** Assert that `outcome` refused the reserved `row` with the outcome its row records, or
 * the one the expected-failure file lists for it, by the token it carries. The file lists
 * the zoned literals, which the WHATWG URL parser refuses, so a URL or a redirect's
 * Location that carries one is refused as malformed and the address check never sees the
 * zone. */
export function expectReservedRefusal(row: ReservedRow, outcome: unknown): void {
	expect(refusalOutcome(outcome), row.name).toBe(row.expected ?? row.outcome);
}

/** A row of the shared redirect-depth corpus (ssrf-redirect-vectors.json, which the Go
 * oracle emits): a chain of `hops` redirects, and the guarded client's outcome for it. */
export interface RedirectChain {
	name: string;
	hops: number;
	outcome: string;
}

/** Every row of the shared redirect-depth corpus. */
export const REDIRECT_CHAINS: readonly RedirectChain[] = registryRows("ssrf-redirect", redirectVectorsFile.vectors);

/** The longest chain the redirect-depth corpus follows: the redirect cap. */
export const REDIRECT_CAP = Math.max(...REDIRECT_CHAINS.filter((v) => v.outcome === ACCEPTED).map((v) => v.hops));

/** A row of the shared scheme corpus (ssrf-scheme-vectors.json, which the Go oracle emits):
 * a scheme, whether a URL of it names a port, and the outcome of a request to such a URL on a
 * client that dials http and https. */
export interface SchemeRow {
	name: string;
	scheme: string;
	port: boolean;
	outcome: string;
}

/** Every row of the shared scheme corpus. */
export const SCHEME_ROWS: readonly SchemeRow[] = registryRows("ssrf-scheme", schemeVectorsFile.vectors);

/** A row of the shared redirect-scheme corpus (ssrf-redirect-scheme-vectors.json, which the
 * Go oracle emits): one redirect hop, from a URL of scheme `from` to a target of scheme `to`,
 * and the outcome of following it on a client that dials http and https. */
export interface RedirectSchemeRow {
	name: string;
	from: string;
	to: string;
	outcome: string;
}

/** Every row of the shared redirect-scheme corpus. */
export const REDIRECT_SCHEME_ROWS: readonly RedirectSchemeRow[] = registryRows(
	"ssrf-redirect-scheme",
	redirectSchemeVectorsFile.vectors,
);

/** `addr` as the host of a URL: an IPv6 literal is bracketed, and a zone in it is written
 * the RFC 6874 way, its "%" escaped as "%25". */
export function urlHost(addr: string): string {
	return addr.includes(":") ? `[${addr.replaceAll("%", "%25")}]` : addr;
}

/** A row of the refusal-header corpus (refusal-header-vectors.json), which
 * refusal-header.parity.test.ts replays on both legs. */
export interface RefusalHeaderRow {
	name: string;
	leg: string;
	strict: boolean;
	status: number;
	content_type: string;
	body: string;
	/** Each field line as [name, value], in order. */
	headers: string[][];
	carried: Record<string, string>;
	/** refused:<what ForaCallError.reasonOf() reports>. */
	outcome: string;
	/** The failure's kind, or "" where the row records none. */
	kind: string;
	hint: { content_rules: string; content_rules_state: string; exchange: string; exchange_state: string };
}

const refusalHeaderCorpus: { refusals: RefusalHeaderRow[] } = refusalHeaderFile;

/** Every row of the refusal-header corpus. */
export const refusalHeaderRows = registryRows("refusal-header", refusalHeaderCorpus.refusals);

/** The row's own answer: its status, its body, and its content type and then its field
 * lines in order, a repeated name going out as separate field lines. */
export function refusalHeaderAnswer(row: RefusalHeaderRow): Answer {
	const lines = row.headers.map(([name = "", value = ""]) => [name, value] as const);
	return Answer.bytes(row.body, row.status, [["content-type", row.content_type], ...lines]);
}

/** Fails unless `err` carries what the row records: the fields, the status beside them,
 * the failure's kind where the row records one, and the discovery hint a caller parses
 * from the two. */
export function expectRecordedFields(err: ForaCallError, row: RefusalHeaderRow): void {
	if (Object.keys(row.carried).length === 0) {
		// The whole set, not only the row's names: a failure that carries nothing carries
		// nothing at all.
		expect([...err.headers]).toEqual([]);
	} else {
		expect(err.status).toBe(row.status);
		for (const [name, value] of Object.entries(row.carried)) {
			expect(err.headers.get(name)).toBe(value);
			expect(err.message).not.toContain(value);
		}
	}
	if (row.kind !== "") expect(err.kind).toBe(row.kind);
	expect(outcomeOf(false, err.reasonOf())).toBe(row.outcome);
	const hint = parseDiscoveryHint(err.status ?? 0, err.headers);
	expect({
		content_rules: hint.contentRules ?? "",
		content_rules_state: hint.contentRulesState,
		exchange: hint.exchange ?? "",
		exchange_state: hint.exchangeState,
	}).toEqual(row.hint);
}

/** A registration pre-check row of the synthesized-detail corpus
 * (synthesized-detail-vectors.json). */
export interface PrecheckVector {
	name: string;
	schema: string;
	data: Record<string, unknown>;
	/** refused:<what ForaCallError.reasonOf() reports>. */
	outcome: string;
	domain: string;
	message: string;
	reason_field: string;
	reason_enum: string;
	field_error_paths: string[];
	peer_message: string;
}

/** A content-leg row of the synthesized-detail corpus. */
export interface EdgeRefusalVector {
	name: string;
	reason_token: string;
	/** refused:<what ForaCallError.reasonOf() reports>. */
	outcome: string;
	domain: string;
	message: string;
	reason_field: string;
	reason_enum: string;
	peer_message: string;
}

const synthesizedDetailCorpus: { registration_precheck: PrecheckVector[]; edge_refusal: EdgeRefusalVector[] } =
	synthesizedDetailFile;

/** The registration pre-check's rows, replayed in process (synthesized-detail.parity.test.ts). */
export const precheckVectors = registryRows(
	"synthesized-detail.registration_precheck",
	synthesizedDetailCorpus.registration_precheck,
);

/** The content leg's rows, replayed against a live edge (synthesized-detail.parity.test.ts). */
export const edgeVectors = registryRows("synthesized-detail.edge_refusal", synthesizedDetailCorpus.edge_refusal);

/** Assert the detail on `err` matches what the oracle recorded for `v`. */
export function expectsRecordedDetail(
	err: ForaCallError,
	v: Pick<EdgeRefusalVector, "outcome" | "domain" | "message" | "reason_field" | "reason_enum" | "peer_message">,
): void {
	expect(outcomeOf(false, err.reasonOf())).toBe(v.outcome);
	expect(err.detail).toBeDefined();
	const detail = err.detail as NonNullable<typeof err.detail>;
	expect(detail.domain ?? "").toBe(v.domain);
	expect(detail.message ?? "").toBe(v.message);
	expectRecordedReason(detail, v);
	// Nothing this SDK wrote itself is attributed to a peer. Every detail in this corpus
	// is one the SDK authored, so the recorded peer_message is empty on every row; this
	// port once derived the field from whatever detail was at hand, including these.
	expect(err.peerMessage ?? "").toBe(v.peer_message);
}
