// Document-read parity (TypeScript side) — replay of the shared Go-oracle corpus.
//
// Mirrors the sdk/python sibling test_document_fetch_parity.py and the Go leg
// sdk/go/resolvers/document_fetch_corpus_test.go.
//
// Every document read ends in one decision about the status it was answered with, made in
// the one read every document shares: a 200 is read, a 404 is a missing document on every
// read, any 3xx is a refused redirect on a key-directory read, and anything else is an
// unavailable document. The corpus records that decision for each status; this replays it
// through fetchDocument, refusing redirects for a key directory and following them
// otherwise. Each failure is also checked for what every vector shares: it is a
// DirectoryUnavailable and never an UnknownKey, and it never carries the Location the
// server chose.
import { describe } from "vitest";
import vectorsFile from "../../go/resolvers/testdata/document-fetch-vectors.json";
import { DirectoryUnavailable, DocumentNotFound, RedirectRefused, UnknownKey } from "../resolvers/errors.ts";
import { fetchDocument } from "../resolvers/fetch.ts";
import { Answer } from "./harness/answers.ts";
import { rejection } from "./harness/client.ts";
import type { OwnClient } from "./harness/clients.ts";
import type { Peer } from "./harness/peers.ts";
import { expect, test } from "./harness/test.ts";

type DocumentFetchVector = {
	name: string;
	read: string;
	status: number;
	location: string;
	verdict: string;
};
const vectors = (vectorsFile as { vectors: DocumentFetchVector[] }).vectors;

const READ_PATH = "/.well-known/http-message-signatures-directory";

/** The peer answers the vector's status to every request, with its Location when it carries
 * one, and the read goes through a user's own fetch pointed at it. */
function read(v: DocumentFetchVector, peer: Peer, own: OwnClient): Promise<unknown> {
	expect(["key_directory", "document"]).toContain(v.read);
	peer.answer(Answer.bytes("", v.status, v.location !== "" ? { location: v.location } : {}));
	return rejection(fetchDocument(own.fetch, peer.urlFor(READ_PATH), { noRedirect: v.read === "key_directory" }));
}

describe("document-fetch corpus", () => {
	test("carries a control for each read", () => {
		const reads = new Set(vectors.filter((v) => v.verdict === "ok").map((v) => v.read));
		expect([...reads].sort()).toEqual(["document", "key_directory"]);
	});

	test.for(vectors.map((v) => [v.name, v] as const))("%s", async ([_name, v], { peer, ownClient }) => {
		const failure = await read(v, peer, ownClient(peer));
		expect(peer.requests.length, "the read reached the peer").toBeGreaterThan(0);
		if (v.verdict === "ok") {
			expect(failure).toBeUndefined();
			return;
		}
		expect(failure).toBeInstanceOf(DirectoryUnavailable);
		expect(failure).not.toBeInstanceOf(UnknownKey);
		// Specific before generic: both subclasses are DirectoryUnavailable too.
		const got =
			failure instanceof RedirectRefused
				? "redirect_refused"
				: failure instanceof DocumentNotFound
					? "not_found"
					: "unavailable";
		expect(got).toBe(v.verdict);
		if (v.location !== "") expect((failure as Error).message).not.toContain(v.location);
	});
});
