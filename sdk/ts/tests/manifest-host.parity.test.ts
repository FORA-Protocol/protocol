// Replays manifest-host-vectors.json: which host each face that reads
// /.well-known/fora.json, or the WBA key directory of a bare host, dials for the host it is
// handed, or which refusal it answers with before dialling.
//
// Every such read takes the host as the wire carries one (isBareDomain, a port allowed), the
// rule the Go oracle's ParseHost applies. Each row hands its host to its face (HOST_FACES)
// with `ownClient`, a client a user supplies, which dials the peer for any URL whatever host
// it names, and the peer reports the authority it received in `request.url`. An accepted row
// dials exactly https://expected_host followed by the row's path; a refused row dials nothing
// and carries the row's token.
import { describe } from "vitest";
import corpus from "../../go/resolvers/testdata/manifest-host-vectors.json";
import { ACCEPTED, callOutcome, cases, expectedOutcome } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";
import { HOST_FACES } from "./harness/trust-legs.ts";

interface ManifestHostRow {
	name: string;
	face: string;
	host: string;
	path: string;
	expected_host: string;
	outcome: string;
}

const rows = (corpus as { vectors: ManifestHostRow[] }).vectors;

describe("well-known document host parity with the Go oracle", () => {
	test("the corpus is non-empty", () => {
		expect(rows.length).toBeGreaterThan(0);
	});

	test.for(cases("manifest-host", rows))("$pointer", async ({ pointer, row }, { peer, ownClient }) => {
		const face = HOST_FACES[row.face];
		if (face === undefined) throw new Error(`${pointer}: no face ${row.face}`);
		const want = expectedOutcome(pointer, row.outcome);

		const { outcome, failure } = await callOutcome(() => face(row.host, { fetch: ownClient(peer).fetch }));

		if (want !== ACCEPTED) {
			expect(peer.requests, `${pointer}: the row is ${want}, so the read must dial nothing`).toHaveLength(0);
			expect(outcome, String(failure)).toBe(want);
			return;
		}
		expect(peer.only().url, pointer).toBe(`https://${row.expected_host}${row.path}`);
	});
});
