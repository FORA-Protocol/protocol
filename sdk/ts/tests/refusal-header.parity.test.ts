// Replay of the refusal-header corpus (refusal-header-vectors.json), over real sockets.
//
// The corpus is the cross-language contract for which failures carry the header fields of
// the answer that produced them: an answer of status 400 or above, on the RPC legs and the
// delivery fetch, and never a redirect or a 2xx the client could not read. Each row serves
// its own answer from a real server, so the fields arrive through undici exactly as they
// would in production, and the replay checks what ForaCallError.headers carries, the status
// beside it, the failure's kind where the row records one, and the discovery hint a caller
// parses from the two.
import { describe } from "vitest";
import vectorsFile from "../../go/connect/testdata/refusal-header-vectors.json";
import type { ForaCallError } from "../client/errors.ts";
import { parseDiscoveryHint } from "../src/discovery-hint.ts";
import { Answer } from "./harness/answers.ts";
import { callError } from "./harness/client.ts";
import type { Peer } from "./harness/peers.ts";
import { expect, type Fixtures, test } from "./harness/test.ts";
import { viewAs } from "./harness/view.ts";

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

// The JSON module's inferred type keys each row's `carried` by that row's own field names,
// so no one Row type overlaps them all; the replay reads rows generically.
const rows = viewAs<{ refusals: Row[] }>(vectorsFile).refusals;

async function failure(row: Row, peer: Peer, client: Fixtures["client"]): Promise<ForaCallError> {
	// One field line per pair, so a repeated name goes out as separate lines.
	peer.answer(Answer.bytes(row.body, row.status, [["content-type", row.content_type], ...row.headers]));
	if (row.leg === "rpc") return callError(client(peer, { strict: row.strict }).discover({ exchange: peer.host }));
	return callError(client(peer).fetch(peer.urlFor("/doc")));
}

describe("refusal-header corpus", () => {
	for (const row of rows) {
		test(row.name, async ({ peer, client }) => {
			const err = await failure(row, peer, client);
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

	test("pins both outcomes on both legs", () => {
		const seen = new Set(rows.map((r) => `${r.leg} ${Object.keys(r.carried).length > 0}`));
		expect([...seen].sort()).toEqual(["content false", "content true", "rpc false", "rpc true"]);
		// A strict row whose kind strict decoding decides, or no row needs the option.
		expect(rows.some((r) => r.strict && r.kind === "malformed")).toBe(true);
		expect(rows.some((r) => r.hint.exchange_state === "valid")).toBe(true);
	});
});
