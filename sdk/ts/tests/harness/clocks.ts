// The clock a test hands the SDK (ADR-005 `clock`): it starts at a fixed instant and moves
// only when the test advances it.

import { vi } from "vitest";

/** 2026-05-01T12:00:00Z, where a clock starts unless the test names another instant. */
export const CLOCK_START = Date.UTC(2026, 4, 1, 12, 0, 0);

/** A clock that reads one instant until it is advanced. `now` and `unix` are fields, so a
 * test passes `clock.now` where an SDK clock parameter wants a function of epoch
 * milliseconds, and `clock.unix` where it wants one of epoch seconds. */
export class Clock {
	private ms: number;
	private driving = false;

	/** `restore` registers what puts the real clock back when the test ends. */
	constructor(
		at: number | string | Date = CLOCK_START,
		private readonly restore: (undo: () => void) => void = () => undefined,
	) {
		this.ms = typeof at === "number" ? at : new Date(at).getTime();
		if (Number.isNaN(this.ms)) throw new Error(`clock: ${String(at)} is not an instant`);
	}

	/** The instant in epoch milliseconds. */
	readonly now = (): number => this.ms;

	/** The instant in whole epoch seconds. */
	readonly unix = (): number => Math.floor(this.ms / 1000);

	private pending: { at: number; resolve: () => void }[] = [];

	/** A timer on this clock, for an SDK `after` parameter: resolves once `advance` has moved
	 * the clock to or past `ms` from now, and at once for a delay of zero or less. */
	readonly after = (ms: number): Promise<void> =>
		new Promise<void>((resolve) => {
			if (ms <= 0) resolve();
			else this.pending.push({ at: this.ms + ms, resolve });
		});

	/** Moves the clock forward by `ms` milliseconds, firing each timer that falls due. */
	advance(ms: number): void {
		this.set(this.ms + ms);
	}

	/** Moves the clock to the instant `ms`, in epoch milliseconds. */
	set(ms: number): void {
		this.ms = ms;
		if (this.driving) vi.setSystemTime(ms);
		const due = this.pending.filter((t) => t.at <= this.ms);
		this.pending = this.pending.filter((t) => t.at > this.ms);
		for (const t of due) t.resolve();
	}

	/** Makes `Date.now()` and `new Date()` read this clock until the test ends, for the test of
	 * a code path that reads the wall clock when no clock is given. Timers keep running. */
	driveDate(): void {
		if (this.driving) return;
		this.driving = true;
		vi.useFakeTimers({ toFake: ["Date"] });
		vi.setSystemTime(this.ms);
		this.restore(() => vi.useRealTimers());
	}

	/** The real clock, in epoch milliseconds: the only read of the wall clock in a test file,
	 * for the test of a clock parameter's default. The harness reads it too, where a peer verifies a
	 * request and no clock is given. */
	wall(): number {
		return Date.now();
	}
}

/** The `clock` fixture: a clock at `at`, or at CLOCK_START. */
export type NewClock = (at?: number | string | Date) => Clock;

/** A buffered signal that bridges an SDK hook (such as a poller's armed or cycle seam) to the
 * test: `fire` is the hook, and `wait` resolves once it has fired, for each firing in turn. */
export function signal(): { fire: () => void; wait: () => Promise<void> } {
	const buffer: true[] = [];
	const waiters: Array<() => void> = [];
	return {
		fire() {
			const w = waiters.shift();
			if (w) w();
			else buffer.push(true);
		},
		wait() {
			if (buffer.shift()) return Promise.resolve();
			return new Promise<void>((resolve) => waiters.push(resolve));
		},
	};
}
