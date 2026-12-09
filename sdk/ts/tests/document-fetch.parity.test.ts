// Document-read parity (TypeScript side) — replay of the shared Go-oracle corpus.
//
// Mirrors the sdk/python sibling test_document_fetch_parity.py and the Go leg
// sdk/go/resolvers/document_fetch_corpus_test.go.
//
// Every document read ends in one decision about the status it was answered with, made in
// the one read every document shares: a 200 is read, a 404 is a missing document on every
// read, any 3xx is a refused redirect on a read that follows no redirect, and anything else
// is an unavailable document. The corpus records that decision for each status. A
// key_directory or document row is replayed through fetchDocument, refusing redirects for a
// key directory and following them otherwise. A manifest or revocation_list row is replayed
// through the public reader of that document, readManifest or readRevocationList: profile
// 1.1 reads both with no redirect, and a row that answers with a redirect points it at the
// same document on the same origin, so a reader that follows it reads the document: the
// replay serves the document where the row's location column points. Each failure is also
// checked for what every vector shares: it is a DirectoryUnavailable and never an
// UnknownKey, and it never carries the Location the server chose.
import { describe } from "vitest";
import vectorsFile from "../../go/resolvers/testdata/document-fetch-vectors.json";
import { DirectoryUnavailable, UnknownKey } from "../resolvers/errors.ts";
import { fetchDocument } from "../resolvers/fetch.ts";
import { readManifest, readRevocationList } from "../resolvers/index.ts";
import { refusalReason } from "../src/refusal.ts";
import { Answer } from "./harness/answers.ts";
import { rejection } from "./harness/client.ts";
import type { OwnClient } from "./harness/clients.ts";
import { ACCEPTED, cases, expectedOutcome, outcomeOf } from "./harness/corpus.ts";
import { ANCHOR_MS, manifest, type Origin, REVOCATION_PATH, revocations } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

type DocumentFetchVector = {
	name: string;
	read: string;
	status: number;
	location: string;
	/** accepted, or refused:<token>. */
	outcome: string;
};
const vectors = (vectorsFile as { vectors: DocumentFetchVector[] }).vectors;

const READ_PATH = "/.well-known/http-message-signatures-directory";

function answerOf(v: DocumentFetchVector): Answer {
	return Answer.bytes("", v.status, v.location !== "" ? { location: v.location } : {});
}

/** A manifest or revocation_list row's arrangement, through the origin method `serveDoc`
 * that serves that document: `doc` for a 200, else the row's answer, and `doc` at the row's
 * location when it names one. */
function serve(
	v: DocumentFetchVector,
	origin: Origin,
	serveDoc: (doc: Record<string, unknown> | Answer) => Origin,
	doc: Record<string, unknown>,
): void {
	if (v.status === 200) {
		serveDoc(doc);
		return;
	}
	serveDoc(answerOf(v));
	if (v.location !== "") origin.route(v.location, Answer.json(doc));
}

/** Reads the row's answer as the row's read does. key_directory and document rows go through
 * a user's own fetch pointed at the peer; manifest and revocation_list rows through the public
 * reader, which trusts the peer's test CA. */
function read(v: DocumentFetchVector, origin: Origin, own: OwnClient): Promise<unknown> {
	switch (v.read) {
		case "key_directory":
		case "document":
			origin.answer(answerOf(v));
			return rejection(fetchDocument(own.fetch, origin.urlFor(READ_PATH), { noRedirect: v.read === "key_directory" }));
		case "manifest":
			serve(v, origin, (doc) => origin.manifest(doc), manifest());
			return rejection(readManifest(origin.host, { ca: origin.trust }));
		case "revocation_list":
			serve(v, origin, (doc) => origin.revocations(doc), revocations(new Date(ANCHOR_MS).toISOString(), []));
			return rejection(readRevocationList(origin.urlFor(REVOCATION_PATH), { ca: origin.trust }));
		default:
			throw new Error(`read ${v.read} is none the corpus defines`);
	}
}

describe("document-fetch corpus", () => {
	test("carries a control for each read", () => {
		const reads = new Set(vectors.filter((v) => v.outcome === ACCEPTED).map((v) => v.read));
		expect([...reads].sort()).toEqual(["document", "key_directory", "manifest", "revocation_list"]);
	});

	test.for(cases("document-fetch", vectors))("$pointer", async ({ pointer, row: v }, { origin, ownClient }) => {
		const failure = await read(v, origin, ownClient(origin));
		expect(origin.requests.length, "the read reached the peer").toBeGreaterThan(0);
		expect(outcomeOf(failure === undefined, refusalReason(failure)), `${pointer}: ${String(failure)}`).toBe(
			expectedOutcome(pointer, v.outcome),
		);
		if (failure === undefined) return;
		expect(failure).toBeInstanceOf(DirectoryUnavailable);
		expect(failure).not.toBeInstanceOf(UnknownKey);
		if (v.location !== "") expect((failure as Error).message).not.toContain(v.location);
	});
});
