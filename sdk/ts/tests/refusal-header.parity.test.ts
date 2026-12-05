// Replay of the refusal-header corpus (refusal-header-vectors.json), over real sockets.
//
// The corpus is the cross-language contract for which failures carry the header fields of
// the answer that produced them: an answer of status 400 or above, on the RPC legs and the
// delivery fetch, and never a redirect or a 2xx the client could not read. Each row serves
// its own answer from a real server, so the fields arrive through undici exactly as they
// would in production, and the replay checks what ForaCallError.headers carries, the status
// beside it, the failure's kind where the row records one, and the discovery hint a caller
// parses from the two.
//
// The RPC rows are replayed through the client's discover verb, and the delivery rows
// through its fetch, each against a peer that plays the exchange or the edge.
import { describe } from "vitest";
import type { ForaCallError } from "../client/errors.ts";
import { callError } from "./harness/client.ts";
import {
	expectRecordedFields,
	type RefusalHeaderRow,
	refusalHeaderAnswer,
	refusalHeaderRows,
} from "./harness/corpus.ts";
import { fetchFails } from "./harness/peernet.ts";
import type { Peer } from "./harness/peers.ts";
import { expect, type Fixtures, test } from "./harness/test.ts";

function failure(row: RefusalHeaderRow, peer: Peer, client: Fixtures["client"]): Promise<ForaCallError> {
	peer.answer(refusalHeaderAnswer(row));
	return callError(client(peer, { strict: row.strict }).discover({ exchange: peer.host }));
}

describe("refusal-header corpus", () => {
	for (const row of refusalHeaderRows.filter((r) => r.leg === "rpc")) {
		test(row.name, async ({ peer, client }) => {
			expectRecordedFields(await failure(row, peer, client), row);
		});
	}

	for (const row of refusalHeaderRows.filter((r) => r.leg === "content")) {
		test(`${row.name} (delivery)`, async ({ peer, client }) => {
			expectRecordedFields(await fetchFails(peer, client, refusalHeaderAnswer(row)), row);
		});
	}

	test("pins both outcomes on both legs", () => {
		const seen = new Set(refusalHeaderRows.map((r) => `${r.leg} ${Object.keys(r.carried).length > 0}`));
		expect([...seen].sort()).toEqual(["content false", "content true", "rpc false", "rpc true"]);
		expect(refusalHeaderRows.some((r) => r.hint.exchange_state === "valid")).toBe(true);
		// A strict row whose kind strict decoding decides, or no row needs the option.
		expect(refusalHeaderRows.some((r) => r.strict && r.kind === "malformed")).toBe(true);
	});
});
