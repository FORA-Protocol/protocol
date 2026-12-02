// Replay of the refusal-header corpus (refusal-header-vectors.json), over real sockets.
//
// The corpus is the cross-language contract for which failures carry the header fields of
// the answer that produced them: an answer of status 400 or above, on the RPC legs and the
// delivery fetch, and never a redirect or a 2xx the client could not read. Each row serves
// its own answer from a real server, so the fields arrive through undici exactly as they
// would in production, and the replay checks what ForaCallError.headers carries, the status
// beside it, and the discovery hint a caller parses from the two.
//
// The RPC rows dial through the configured leg's default send, which reaches the loopback
// listener as given. The delivery rows dial through the SSRF guard, so they are replayed
// against a live edge in refusal-header.parity.peer.test.ts.
import { createServer } from "node:http";
import { describe, expect, it } from "vitest";
import { ForaCallError } from "../client/errors.ts";
import { discoverAt } from "./call-errors.ts";
import { close, listen } from "./loopback-listener.ts";
import { answering, expectRecordedFields, type Row, rows } from "./refusal-header-rows.ts";

async function failure(row: Row): Promise<ForaCallError> {
	const server = createServer(answering(row));
	const { port } = await listen(server);
	try {
		const err = await discoverAt(Number(port), { strict: row.strict }).then(
			() => undefined,
			(e: unknown) => e,
		);
		expect(err).toBeInstanceOf(ForaCallError);
		return err as ForaCallError;
	} finally {
		await close(server);
	}
}

describe("refusal-header corpus", () => {
	for (const row of rows.filter((r) => r.leg === "rpc")) {
		it(row.name, async () => {
			expectRecordedFields(await failure(row), row);
		});
	}

	it("pins both outcomes on both legs", () => {
		const seen = new Set(rows.map((r) => `${r.leg} ${Object.keys(r.carried).length > 0}`));
		expect([...seen].sort()).toEqual(["content false", "content true", "rpc false", "rpc true"]);
		expect(rows.some((r) => r.strict)).toBe(true);
		expect(rows.some((r) => r.hint.exchange_state === "valid")).toBe(true);
	});
});
