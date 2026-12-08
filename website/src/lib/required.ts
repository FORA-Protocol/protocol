/** The value, which the caller knows is there; throws naming `what` when it is not. */
export function required<T>(value: T | undefined | null, what: string): T {
	if (value === undefined || value === null) throw new Error(`${what} is missing`);
	return value;
}
