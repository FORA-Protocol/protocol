// The one place a test states a shape that its input does not carry in its type.

/** `value` read as a `T`. A parity replay uses it for a committed JSON file, whose inferred
 * type keys each row by its own field names, and a refusal test for an input that the type
 * system would keep out of the call it is testing. The caller owns the claim that `value`
 * has the shape. */
export function viewAs<T>(value: unknown): T {
	return value as T;
}

/** `value`, which a test has just shown to be there: it throws, naming `what`, when it is not,
 * so a test that skipped the check fails here and not on a later read of `undefined`. It is the
 * checked form of the non-null assertion. */
export function present<T>(value: T | null | undefined, what: string): T {
	if (value === undefined || value === null) throw new Error(`expected ${what} to be present`);
	return value;
}
