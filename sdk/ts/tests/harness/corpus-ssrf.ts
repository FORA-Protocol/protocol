// The shared SSRF corpora, read through the registry: the address, redirect-depth, scheme and
// redirect-scheme rows the guard's replays run.

import { expect } from "vitest";
import addressVectorsFile from "../../../go/resolvers/testdata/ssrf-address-vectors.json";
import redirectSchemeVectorsFile from "../../../go/resolvers/testdata/ssrf-redirect-scheme-vectors.json";
import redirectVectorsFile from "../../../go/resolvers/testdata/ssrf-redirect-vectors.json";
import schemeVectorsFile from "../../../go/resolvers/testdata/ssrf-scheme-vectors.json";
import {
	ACCEPTED,
	type Case,
	cases,
	expectedOutcome,
	ownResultApplies,
	refusalOutcome,
	registryRows,
} from "./corpus.ts";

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
