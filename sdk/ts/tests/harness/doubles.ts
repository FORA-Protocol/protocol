// The transport doubles of the document-read suites: a `fetch` a user supplies that answers
// WHATWG Responses, misbehaves, or never answers, and the runtime states those reads meet
// (a runtime with no AbortController, a clock that runs past the read's deadline). They are
// for the tests of the readers' own bounds, which must hold whatever transport is injected;
// a test that sends a request uses the `peer` fixture.

import { onTestFinished, vi } from "vitest";

import { fetchRouting } from "./loopback.ts";
import type { stalledBody } from "./origin.ts";

/** A 200 answer carrying `body` under `contentType`. */
export const okResponse = (body: BodyInit, contentType = "application/json"): Response =>
	new Response(body, { status: 200, headers: { "content-type": contentType } });

/** A redirect to `location`, which may be empty. */
export const redirectResponse = (location: string, status = 302): Response =>
	new Response(null, { status, headers: { location } });

/** An answer with `status` and no body, as a 304 or a 404 carries. */
export const emptyResponse = (status: number): Response => new Response(null, { status });

/** A 200 answer whose transport followed a redirect although it was asked not to. */
export function followedResponse(): Response {
	const followed = okResponse("{}");
	Object.defineProperty(followed, "redirected", { value: true });
	return followed;
}

/** Makes the runtime lack AbortController and AbortSignal, as Fastly Compute's does, until the
 * test ends. They are set to undefined rather than deleted, because Node's own Response reads
 * the global AbortSignal when it first loads. */
export function lackAbortControl(): void {
	vi.stubGlobal("AbortController", undefined);
	vi.stubGlobal("AbortSignal", undefined);
	onTestFinished(() => {
		vi.unstubAllGlobals();
	});
}

/** Makes the runtime's AbortController throw `boom` when built, until the test ends. */
export function breakAbortController(boom: Error): void {
	vi.stubGlobal(
		"AbortController",
		class {
			constructor() {
				throw boom;
			}
		},
	);
	onTestFinished(() => {
		vi.unstubAllGlobals();
	});
}

/** Runs the timers named by `toFake` (all of them by default) on a fake clock until the test
 * ends, and returns what moves it. */
export function fakeTimers(toFake?: ("setTimeout" | "clearTimeout")[]): { advance(ms: number): Promise<void> } {
	vi.useFakeTimers(toFake === undefined ? {} : { toFake });
	onTestFinished(() => {
		vi.useRealTimers();
	});
	return {
		advance: async (ms) => {
			await vi.advanceTimersByTimeAsync(ms);
		},
	};
}

/** A transport that has one answer pending, which the test gives when it chooses. */
export function lateTransport() {
	let resolveAnswer: ((resp: Response) => void) | undefined;
	const transport = fetchRouting(
		() =>
			new Promise<Response>((resolve) => {
				resolveAnswer = resolve;
			}),
	);
	return {
		...transport,
		/** Answers the pending request with `body` as a 200. */
		answer(body: BodyInit): void {
			resolveAnswer?.(okResponse(body));
		},
	};
}

/** A transport that never answers. */
export function silentTransport() {
	return fetchRouting(() => new Promise<Response>(() => undefined));
}

/** A transport that answers a 200 whose body is the stream of `body`. */
export function streamingTransport(body: ReturnType<typeof stalledBody>) {
	return fetchRouting(async () => new Response(body.stream));
}

/** The four transports a deadline test reads through: one that never answers, two whose bodies
 * stall or are cut off, and one whose answer comes late. */
export function deadlineTransports(stalled: ReturnType<typeof stalledBody>, cutOff: ReturnType<typeof stalledBody>) {
	const late = lateTransport();
	return { all: [silentTransport(), streamingTransport(stalled), streamingTransport(cutOff), late], late };
}
