// The refusal-header corpus (refusal-header-vectors.json), as the two replays read it: the
// RPC rows in process (refusal-header.parity.test.ts) and the delivery rows against a live
// edge (refusal-header.parity.peer.test.ts).

import type { IncomingMessage, ServerResponse } from "node:http";

import { expect } from "vitest";

import vectorsFile from "../../go/connect/testdata/refusal-header-vectors.json";
import type { ForaCallError } from "../client/errors.ts";
import { parseDiscoveryHint } from "../src/discovery-hint.ts";

export interface Row {
	name: string;
	leg: string;
	strict: boolean;
	status: number;
	content_type: string;
	body: string;
	/** Each field line as [name, value], in order. */
	headers: string[][];
	carried: Record<string, string>;
	hint: { content_rules: string; content_rules_state: string; exchange: string; exchange_state: string };
}

const corpus: { refusals: Row[] } = vectorsFile;

/** Every row of the corpus. */
export const rows = corpus.refusals;

/** A request listener that answers with the row's own answer: its status, content type,
 * body and field lines, a repeated name going out as separate field lines. */
export function answering(row: Row): (req: IncomingMessage, res: ServerResponse) => void {
	return (_req, res) => {
		const lines = new Map<string, string[]>();
		for (const [name = "", value = ""] of row.headers) {
			lines.set(name, [...(lines.get(name) ?? []), value]);
		}
		res.setHeader("content-type", row.content_type);
		for (const [name, values] of lines) res.setHeader(name, values);
		res.writeHead(row.status);
		res.end(row.body);
	};
}

/** Fails unless `err` carries what the row records: the fields, the status beside them,
 * and the discovery hint a caller parses from the two. */
export function expectRecordedFields(err: ForaCallError, row: Row): void {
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
	const hint = parseDiscoveryHint(err.status ?? 0, err.headers);
	expect({
		content_rules: hint.contentRules ?? "",
		content_rules_state: hint.contentRulesState,
		exchange: hint.exchange ?? "",
		exchange_state: hint.exchangeState,
	}).toEqual(row.hint);
}
