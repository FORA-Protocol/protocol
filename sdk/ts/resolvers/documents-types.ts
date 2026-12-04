// The types of the document readers (see documents.ts).

import type { Ed25519Verify } from "../src/pop.ts";
import type { StrictMessage } from "../src/strict-core.ts";
import type { FetchLike } from "./fetch.ts";

/** One document a reader fetched and accepted. */
export interface Document<T> {
	/** The parsed generated model. */
	message: T;
	/** The Content-Type essence the document was served under, lowercased and without
	 * parameters. For the manifest and the WBA directory it is the media type the
	 * protocol names, since anything else is refused; for a revocation list, which the
	 * protocol names none for, it is whatever was served, or undefined. */
	mediaType: string | undefined;
	/** The URL that was fetched. */
	url: string;
	/** The bytes as served. */
	body: Uint8Array;
}

/** The document a License.uri names, verified against License.uri_digest. */
export interface LicenseDocument {
	/** The bytes as served. */
	body: Uint8Array;
	/** The digest of `body` in "method:hexdigest" form. Equal to the license's
	 * uri_digest, since anything else is refused. */
	digest: string;
	/** The Content-Type essence the document was served under, or undefined. The protocol
	 * names no media type for a license document, so it is not checked. */
	mediaType: string | undefined;
	/** The URL that was fetched. */
	url: string;
}

/** How a document reader dials. */
export interface ReadDocumentOptions {
	/** The transport. Required here; the Node entry's readers default it to
	 * guardedFetchFromEnv(), built for the call. */
	fetch: FetchLike;
	/** Used when a reader builds the URL from a domain. Defaults to https. */
	scheme?: string;
	/** The Ed25519 verify primitive readWBADirectory checks the directory's response
	 * signatures with, for a runtime without WebCrypto Ed25519. Defaults to WebCrypto. */
	verifyEd25519?: Ed25519Verify;
	/** The clock, in epoch milliseconds, readWBADirectory judges the directory's response
	 * signatures at. Defaults to Date.now. Only readWBADirectory reads it. */
	now?: () => number;
}

/** How the resolvers' lenient directory read checks a response. */
export interface DirectoryReadOptions {
	/** The epoch-ms clock the response signatures' windows are judged against. Defaults
	 * to Date.now(). */
	now?: number | undefined;
	/** The Ed25519 verify primitive the response signatures are checked with. Defaults to
	 * WebCrypto. */
	verifyEd25519?: Ed25519Verify | undefined;
}

// --- the shared reads: one fetch-and-decode per document --------------------------------

/** What the contract says about one document: its message's strict check, compiled at
 * build time, and the media type it is served under when the protocol names one. */
export interface DocumentKind<T> {
	strict: StrictMessage;
	schema: { safeParse: (v: unknown) => { success: boolean; data?: unknown } };
	mediaType: string | undefined;
	/** Whether `ver` is read before any other member (the manifest's rule). */
	versionGate: boolean;
	/** Carries the model type; never read. */
	readonly model?: T;
}
