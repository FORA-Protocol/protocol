// Replay of the refusal-header corpus (refusal-header-vectors.json), over real sockets.
//
// The corpus is the cross-language contract for which failures carry the header fields of
// the answer that produced them: an answer of status 400 or above, on the RPC legs and the
// delivery fetch, and never a redirect or a 2xx the client could not read. Each row serves
// its own answer from a real server, so the fields arrive through undici exactly as they
// would in production, and the replay checks what ForaCallError.headers carries, the status
// beside it, the failure's kind where the row records one, and the discovery hint a caller
// parses from the two.
import { describe, expect, it } from "vitest";
import vectorsFile from "../../go/connect/testdata/refusal-header-vectors.json";
import type { ForaCallError } from "../client/errors.ts";
import { parseDiscoveryHint } from "../src/discovery-hint.ts";
import { callError, deliveryAt, discoverAt } from "./harness/client.ts";
import { listenAnswering } from "./harness/loopback.ts";
import { isolateSsrfEnv } from "./harness/ssrf-env.ts";

isolateSsrfEnv();

interface Row {
	name: string;
	leg: string;
	strict: boolean;
	status: number;
	content_type: string;
	body: string;
	headers: [string, string][];
	carried: Record<string, string>;
	kind: string;
	hint: { content_rules: string; content_rules_state: string; exchange: string; exchange_state: string };
}

// Through unknown: the JSON module's inferred type keys each row's `carried` by that row's
// own field names, so no one Row type overlaps them all; the replay reads rows generically.
const rows = (vectorsFile as unknown as { refusals: Row[] }).refusals;

async function failure(row: Row): Promise<ForaCallError> {
	// Grouped by name, so a repeated name goes out as separate field lines.
	const lines: Record<string, string[]> = {};
	for (const [name, value] of row.headers) lines[name] = [...(lines[name] ?? []), value];
	const { url, stop } = await listenAnswering(row.status, row.body, { "content-type": row.content_type, ...lines });
	try {
		if (row.leg === "rpc") return await callError(discoverAt(url, { strict: row.strict }));
		return await callError(deliveryAt(`${url}/doc`));
	} finally {
		await stop();
	}
}

describe("refusal-header corpus", () => {
	for (const row of rows) {
		it(row.name, async () => {
			const err = await failure(row);
			if (Object.keys(row.carried).length === 0) {
				// The whole set, not only the row's names: a failure that carries nothing
				// carries nothing at all.
				expect([...err.headers]).toEqual([]);
			} else {
				expect(err.status).toBe(row.status);
				for (const [name, value] of Object.entries(row.carried)) {
					expect(err.headers.get(name)).toBe(value);
					expect(err.message).not.toContain(value);
				}
			}
			if (row.kind !== "") expect(err.kind).toBe(row.kind);
			const hint = parseDiscoveryHint(err.status ?? 0, err.headers);
			expect({
				content_rules: hint.contentRules ?? "",
				content_rules_state: hint.contentRulesState,
				exchange: hint.exchange ?? "",
				exchange_state: hint.exchangeState,
			}).toEqual(row.hint);
		});
	}

	it("pins both outcomes on both legs", () => {
		const seen = new Set(rows.map((r) => `${r.leg} ${Object.keys(r.carried).length > 0}`));
		expect([...seen].sort()).toEqual(["content false", "content true", "rpc false", "rpc true"]);
		// A strict row whose kind strict decoding decides, or no row needs the option.
		expect(rows.some((r) => r.strict && r.kind === "malformed")).toBe(true);
		expect(rows.some((r) => r.hint.exchange_state === "valid")).toBe(true);
	});
});
