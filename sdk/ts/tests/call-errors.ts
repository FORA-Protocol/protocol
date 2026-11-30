// Shared checks on ForaCallError, and the RPC call the in-process suites drive at a
// loopback listener: the header fields of a failure (call-error-headers and the
// refusal-header replay), the content-coding refusal (client-content-encoding), and the
// covered-header refusal (client-empty-covered-header-wire).

import { expect } from "vitest";

import { ForaCallError } from "../client/errors.ts";
import { createUnarySend } from "../client/send.ts";
import { type UnaryCallOptions, unaryCall } from "../client/transport.ts";

/** A value no message carries by accident, so its absence from `message` is evidence. */
export const PROBE = "probe-6c1f0e";

/** Runs `run` and returns the ForaCallError it rejects with; fails if it rejects with
 * anything else or resolves. */
export async function caughtAsync(run: () => Promise<unknown>): Promise<ForaCallError> {
	const err = await run().then(
		() => undefined,
		(e: unknown) => e,
	);
	expect(err).toBeInstanceOf(ForaCallError);
	return err as ForaCallError;
}

/** Fails when a carried value appears in the error's message: the values are the peer's,
 * so a log line must never repeat them. */
export function expectNotRendered(err: ForaCallError): void {
	for (const [name, value] of err.headers) {
		expect(err.message, `the message renders ${name}`).not.toContain(value);
	}
}

/** A coding the client did not negotiate is refused as malformed, and says so. */
export function expectCodingRefused(failure: unknown): void {
	expect(failure).toBeInstanceOf(ForaCallError);
	expect((failure as ForaCallError).kind).toBe("malformed");
	expect(String((failure as ForaCallError).cause ?? "")).toContain("content-encoding");
}

/** A discover call through the configured leg's default send, with `extra` on top. The
 * home Exchange is the operator's own address, so the send dials the loopback listener on
 * `port` as given, over plaintext. */
export function discoverAt(port: number, extra: Partial<UnaryCallOptions> = {}): Promise<unknown> {
	return unaryCall({
		op: "discover",
		target: { baseURL: `http://127.0.0.1:${port}`, service: "fora.v1.ExchangeService", method: "DiscoverResources" },
		message: {},
		send: createUnarySend({ guarded: false }),
		...extra,
	});
}
