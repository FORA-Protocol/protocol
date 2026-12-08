// Values that are no bound: what a caller passes, by mistake or to relax a limit, where a limit takes a number.

/** A number that removes or confuses a bound. NaN and Infinity compare false against every cap, so a body
 * of any size is not "over" a NaN cap and a deadline of Infinity never fires, and a zero or a negative
 * number bounds nothing sensible. */
export const NOT_A_BOUND: readonly (readonly [string, number])[] = [
	["zero", 0],
	["a negative number", -1],
	["NaN", Number.NaN],
	["Infinity", Number.POSITIVE_INFINITY],
	["negative Infinity", Number.NEGATIVE_INFINITY],
];
