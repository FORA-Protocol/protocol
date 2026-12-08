// Reading the clock a caller may supply, in the unix seconds every signature field is written
// in. A caller's clock reads milliseconds, as Date.now does, and the wall clock stands in for
// one that is absent. Not an entry point of the package.

/** secondsClock turns an optional millisecond clock into one that reads fractional unix
 * seconds, the unit core/window.ts takes. */
export function secondsClock(now?: () => number): () => number {
	return () => (now?.() ?? Date.now()) / 1000;
}

/** unixSeconds is the whole unix second the optional millisecond clock `now` reads, floored
 * as Go's `Time.Unix` is. */
export function unixSeconds(now?: () => number): number {
	return Math.floor(secondsClock(now)());
}
