// The recording transports the TypeScript suites inject in place of a network.
//
// Each records every call it is handed, then answers it, so a test reads from the record
// whether, where and what a face sent. `recording` records a fetch-shaped call, and
// recordingFetch and capturingSend are it typed as a resolver's FetchLike and as a
// signing transport's send; recordingSend records the client's UnarySend. Two recorders
// that differ only in their answer are one recorder with a different answer. The recording
// dispatcher is in recording-dispatcher.ts, because the edge sandboxes bundle this file,
// and undici does not resolve there.

import type { UnaryRequest, UnarySend } from "../client/index.ts";
import type { OutboundInit } from "../core/signing-transport.ts";
import type { FetchInit, FetchLike, FetchResponse } from "../resolvers/fetch.ts";

/** One call a fetch-shaped recorder was handed. */
export type Call<I> = { url: string; init: I };

/** A fetch-shaped function that records every call, then answers it with `answer`. */
export function recording<I, R>(
	answer: (url: string, init: I) => R | Promise<R>,
): { fetch: (url: string, init: I) => Promise<R>; calls: Call<I>[] } {
	const calls: Call<I>[] = [];
	const fetch = async (url: string, init: I): Promise<R> => {
		calls.push({ url, init });
		return answer(url, init);
	};
	return { fetch, calls };
}

/** A resolver transport that answers from `route`, which is handed the URL and the init,
 * by default an empty 200 with no header fields. Like the
 * global fetch, it parses the URL before anything else, so an authority no URL parser
 * accepts throws a TypeError and is not recorded. */
export function recordingFetch(
	route: (url: string, init?: FetchInit) => FetchResponse | Promise<FetchResponse> = () => ({
		status: 200,
		text: async () => "",
	}),
): { fetch: FetchLike; calls: Call<FetchInit | undefined>[] } {
	const { fetch, calls } = recording<FetchInit | undefined, FetchResponse>(route);
	return {
		fetch: (url, init) => {
			new URL(url);
			return fetch(url, init);
		},
		calls,
	};
}

/** The URL of every call `calls` holds, in order. */
export function urlsOf(calls: readonly Call<unknown>[]): string[] {
	return calls.map((c) => c.url);
}

/** One request a capturing send received. */
export type Captured = Call<OutboundInit>;

/** The WHATWG-fetch-shaped send a signing transport wraps: it records every forwarded
 * call, so a test can read the stamped headers and the forwarded body, and answers 200. */
export function capturingSend(): {
	send: (url: string, init: OutboundInit) => Promise<{ status: number }>;
	calls: Captured[];
} {
	const { fetch, calls } = recording<OutboundInit, { status: number }>(() => ({ status: 200 }));
	return { send: fetch, calls };
}

/** The client's unary send: it records every request and answers `answer` as JSON with
 * `status`. */
export function recordingSend(answer: unknown, status = 200): { send: UnarySend; seen: UnaryRequest[] } {
	const seen: UnaryRequest[] = [];
	const send: UnarySend = async (req) => {
		seen.push(req);
		return { status, body: JSON.stringify(answer) };
	};
	return { send, seen };
}
