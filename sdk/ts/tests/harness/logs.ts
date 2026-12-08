// What the SDK writes to the console (ADR-005 `refusal` and its neighbours): a test that asserts
// a warning takes the messages here instead of replacing `console.warn` itself.

import { vi } from "vitest";

/** Runs `body` with `console.warn` recording instead of printing, and returns what `body`
 * returned with what it warned, one string per call with its arguments joined by a space.
 * `console.warn` is the real one again when `body` returns or throws. */
export function captureWarnings<T>(body: () => T): { value: T; warnings: string[] } {
	const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
	try {
		const value = body();
		return { value, warnings: warn.mock.calls.map((args) => args.map(String).join(" ")) };
	} finally {
		warn.mockRestore();
	}
}
