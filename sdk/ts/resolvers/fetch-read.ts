// Reading one response under the document bounds: the deadline, and the body capped at MAX_DOC_BYTES (see fetch.ts).

import { utf8Bytes } from "../src/base64url.ts";
import { concat } from "../src/concat.ts";
import { DirectoryUnavailable } from "./errors.ts";

/** The most bytes one document read accepts. A body past it is refused, never truncated:
 * a truncated document that happens to decode is worse than a refusal. Go's
 * maxWellKnownDocBytes and Python's _MAX_DOC_BYTES; the Node transports in http.ts bound
 * their own buffered reads by this same number. */
export const MAX_DOC_BYTES = 1 << 20; // 1 MiB

/** How long one document read may take in all: every redirect hop and the body included
 * (Go's maxDocumentFetch, Python's total fetch deadline). */
export const DOCUMENT_READ_TIMEOUT_MS = 30_000;

/** The part of a WHATWG body stream a bounded read uses: a reader handing out byte
 * chunks, which the read cancels once it stops reading. */
export interface FetchBodyReader {
	read(): Promise<{ done: boolean; value?: Uint8Array | undefined }>;
	cancel(reason?: unknown): Promise<void>;
}

/** The minimal response shape the resolvers read — a structural subset of the
 * WHATWG `Response`, so the global `fetch` (and undici's) satisfies it.
 *
 * `headers` and `arrayBuffer` are optional so a hand-written FetchLike that predates
 * them keeps working. The document readers use both: a document whose response
 * carries no `headers` has no media type, which the manifest and WBA readers refuse,
 * and a body read without `arrayBuffer` is the UTF-8 encoding of `text()`, which is
 * not the served bytes for a license document that is not UTF-8 text. */
export interface FetchResponse {
	status: number;
	text(): Promise<string>;
	headers?: { get(name: string): string | null };
	arrayBuffer?(): Promise<ArrayBuffer>;
	/** Whether the response is the end of a followed redirect, as a WHATWG Response
	 * reports it. A read asks its transport not to follow redirects, so it refuses one. */
	redirected?: boolean;
	/** The streamed body, as a WHATWG Response carries it. A read through it stops at
	 * MAX_DOC_BYTES without taking the rest of the body; a read without it takes
	 * `arrayBuffer()` or `text()` whole and refuses the result past the cap. */
	body?: { getReader(): FetchBodyReader } | null;
}

/** Registers `stop` to run when a read's deadline passes, and returns its removal. */
type OnExpiry = (stop: () => void) => () => void;

/** The one deadline a read runs under, DOCUMENT_READ_TIMEOUT_MS from its start. */
export interface ReadDeadline {
	/** The signal handed to the transport and aborted at the deadline, or undefined where
	 * the runtime has no AbortController, as Fastly Compute has none. */
	readonly signal: AbortSignal | undefined;
	/** `work`, or the deadline's refusal if the deadline passes first. */
	before<T>(work: Promise<T>): Promise<T>;
	/** What else stops at the deadline: a body being read, an answer still awaited. */
	readonly onExpiry: OnExpiry;
	/** Clears the timer once the read is over. */
	clear(): void;
}

/** startDeadline starts the deadline of a read of `url`. The deadline is a timer the read
 * races, so it holds on every runtime and whatever the transport does. AbortController is
 * looked for here, at each read, not when the module loads; where the runtime has one, the
 * transport is handed its signal. When the timer fires it refuses the read first, then
 * aborts the signal, then runs each registered stop. The order matters: a transport that
 * fails as its signal aborts, or a body that ends because it was cancelled, would
 * otherwise settle the read before the refusal does. */
export function startDeadline(url: string): ReadDeadline {
	const controller = typeof AbortController === "function" ? new AbortController() : undefined;
	const stops = new Set<() => void>();
	let timer: ReturnType<typeof setTimeout> | undefined;
	const expired = new Promise<never>((_resolve, reject) => {
		timer = setTimeout(() => {
			reject(new DirectoryUnavailable(`no complete answer for ${url} within ${DOCUMENT_READ_TIMEOUT_MS} ms`));
			controller?.abort();
			for (const stop of stops) {
				try {
					stop();
				} catch {
					// A stop that fails holds only its own resource; the read is over either way.
				}
			}
		}, DOCUMENT_READ_TIMEOUT_MS);
	});
	// The race below observes the deadline; this stops it surfacing as an unhandled
	// rejection when the read finishes first.
	expired.catch(() => undefined);
	return {
		signal: controller?.signal,
		before: <T>(work: Promise<T>): Promise<T> => Promise.race([work, expired]),
		onExpiry: (stop) => {
			stops.add(stop);
			return () => {
				stops.delete(stop);
			};
		},
		clear: () => {
			if (timer !== undefined) clearTimeout(timer);
		},
	};
}

/** The transport's answer to one hop. One that arrives after the deadline is released
 * unread, as aborting the request releases it where the runtime has a signal to abort. */
export function answerOf(pending: Promise<FetchResponse>, onExpiry: OnExpiry): Promise<FetchResponse> {
	const answer = Promise.resolve(pending);
	const release = onExpiry(() => {
		answer.then(discardBody, () => undefined);
	});
	return answer.finally(release);
}

/** Read a response that carries no stream, whole, and refuse it past MAX_DOC_BYTES. */
async function readUnstreamed(resp: FetchResponse, url: string): Promise<Uint8Array> {
	const bytes =
		resp.arrayBuffer !== undefined ? new Uint8Array(await resp.arrayBuffer()) : utf8Bytes(await resp.text());
	if (bytes.byteLength > MAX_DOC_BYTES) {
		throw new DirectoryUnavailable(`a document over the ${MAX_DOC_BYTES} byte cap: ${url}`);
	}
	return bytes;
}

/** Read a 200's body, refusing it past MAX_DOC_BYTES. Through the streamed body the
 * read stops as soon as the total passes the cap and cancels the rest, so a body that
 * never ends costs at most the cap; without one it takes `arrayBuffer()` (or `text()`)
 * whole and refuses the result. A chunk is accepted by ArrayBuffer.isView rather than
 * instanceof, so a stream from another realm (a Worker isolate, a vm context) reads the
 * same. At the deadline the read cancels the stream itself, with no AbortSignal involved,
 * and refuses what it had: a cancelled stream reports an ordinary end, and a body cut off
 * there is never returned short. */
async function readCapped(resp: FetchResponse, url: string, onExpiry: OnExpiry): Promise<Uint8Array> {
	const stream = resp.body;
	if (stream === undefined || stream === null) return readUnstreamed(resp, url);
	const reader = stream.getReader();
	const stop = (): void => {
		reader.cancel().catch(() => undefined);
	};
	// At the deadline the read stops waiting on the stream; this stops the stream too, and
	// marks the read so it refuses what it had rather than returning it.
	let cutOff = false;
	const release = onExpiry(() => {
		cutOff = true;
		stop();
	});
	try {
		const chunks: Uint8Array[] = [];
		let total = 0;
		for (;;) {
			const { done, value } = await reader.read();
			if (cutOff) throw new DirectoryUnavailable(`the body of ${url} was cut off at the deadline`);
			if (done) break;
			if (value === undefined || !ArrayBuffer.isView(value)) {
				stop();
				throw new DirectoryUnavailable(`a body chunk that is not bytes for ${url}`);
			}
			total += value.byteLength;
			if (total > MAX_DOC_BYTES) {
				stop();
				throw new DirectoryUnavailable(`a document over the ${MAX_DOC_BYTES} byte cap: ${url}`);
			}
			chunks.push(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
		}
		return concat(chunks, total);
	} finally {
		release();
	}
}

/** Release the body of a response the read will not use, so the transport is not left
 * holding a stream open. */
export function discardBody(resp: FetchResponse): void {
	try {
		resp.body
			?.getReader()
			.cancel()
			.catch(() => undefined);
	} catch {
		// A body that cannot be read cannot be held open either.
	}
}

export { readCapped };
