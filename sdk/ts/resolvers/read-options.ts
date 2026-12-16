// How a document reader dials. Edge-safe: the transport is the caller's.

import type { FetchLike } from "./fetch.ts";

/** How a document reader dials. */
export interface ReadDocumentOptions {
	/** The transport. Required here; the Node entry's readers default it to
	 * createGuardedFetch(), built for the call. One the caller supplies is used as given:
	 * the read keeps its own rules over it (fetchDocument), https on every hop among them. */
	fetch: FetchLike;
	/** The clock, in epoch milliseconds, readWBADirectory once judged a directory's response
	 * signatures at.
	 * @deprecated No reader reads it: a key directory's response signature is not checked. */
	now?: () => number;
}
