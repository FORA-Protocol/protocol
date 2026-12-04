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
// The RPC rows dial through the configured leg's default send, which reaches the loopback
// listener as given. The delivery rows dial through the SSRF guard, so they are replayed
// against a live edge in refusal-header.parity.peer.test.ts.
import { describe, expect, it } from "vitest";
import type { ForaCallError } from "../client/errors.ts";
import { callError, discoverAt } from "./harness/client.ts";
import {
	expectRecordedFields,
	type RefusalHeaderRow,
	refusalHeaderAnswer,
	refusalHeaderRows,
} from "./harness/corpus.ts";
import { listenAnswering } from "./harness/loopback.ts";

async function failure(row: RefusalHeaderRow): Promise<ForaCallError> {
	const answer = refusalHeaderAnswer(row);
	const { url, stop } = await listenAnswering(answer.status, answer.body, answer.headers);
	try {
		return await callError(discoverAt(url, { strict: row.strict }));
	} finally {
		await stop();
	}
}

describe("refusal-header corpus", () => {
	for (const row of refusalHeaderRows.filter((r) => r.leg === "rpc")) {
		it(row.name, async () => {
			expectRecordedFields(await failure(row), row);
		});
	}

	it("pins both outcomes on both legs", () => {
		const seen = new Set(refusalHeaderRows.map((r) => `${r.leg} ${Object.keys(r.carried).length > 0}`));
		expect([...seen].sort()).toEqual(["content false", "content true", "rpc false", "rpc true"]);
		expect(refusalHeaderRows.some((r) => r.hint.exchange_state === "valid")).toBe(true);
		// A strict row whose kind strict decoding decides, or no row needs the option.
		expect(refusalHeaderRows.some((r) => r.strict && r.kind === "malformed")).toBe(true);
	});
});
