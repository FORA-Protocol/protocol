// The sizes and timeouts a client is built with, checked when it is built. A value that
// removed a cap would be a way to relax a check, so none is accepted: `NaN` and `Infinity`
// compare false against every bound (a body of any size is "not over" a NaN cap), a zero or
// negative size or time bounds nothing sensible, and a size is a whole number of bytes.

import { DEFAULT_MAX_RPC_READ_BYTES } from "./transport.ts";

/** The limits of a client, as ClientOptions spells them. */
export interface ClientLimits {
	maxRPCReadBytes?: number | undefined;
	callTimeoutMs?: number | undefined;
	contentTimeoutMs?: number | undefined;
	maxContentBytes?: number | undefined;
}

function refuse(name: string, want: string, got: unknown): never {
	throw new TypeError(`ClientOptions.${name} must be ${want}, got ${String(got)}`);
}

// A time in milliseconds: a finite number above zero.
function checkTime(name: string, value: number | undefined): void {
	if (value === undefined) return;
	if (typeof value !== "number" || !Number.isFinite(value) || value <= 0)
		refuse(name, "a finite number above zero", value);
}

// A size in bytes: a whole number of at least one, and at most `max` when the limit may only be lowered.
function checkSize(name: string, value: number | undefined, max: number = Number.MAX_SAFE_INTEGER): void {
	if (value === undefined) return;
	if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1 || value > max) {
		refuse(
			name,
			max === Number.MAX_SAFE_INTEGER ? "a whole number of at least 1" : `a whole number from 1 to ${max}`,
			value,
		);
	}
}

/**
 * checkLimits throws a TypeError for a limit that is not a finite positive number, a size
 * that is not a whole number of bytes, and an RPC read cap above the default: that cap may only
 * be lowered, because every answer is read under it. Absent limits mean their defaults. A
 * positive finite content size or time is the application's own resource policy and is allowed.
 */
export function checkLimits(opts: ClientLimits): void {
	checkSize("maxRPCReadBytes", opts.maxRPCReadBytes, DEFAULT_MAX_RPC_READ_BYTES);
	checkTime("callTimeoutMs", opts.callTimeoutMs);
	checkTime("contentTimeoutMs", opts.contentTimeoutMs);
	checkSize("maxContentBytes", opts.maxContentBytes);
}
