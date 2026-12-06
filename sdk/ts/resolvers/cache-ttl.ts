// The cache lifetime a resolver option may ask for, and the default every resolver that
// takes one falls back to. One place, because a default and a "positive or fall back"
// rule written once per resolver are rules the resolvers can disagree about.

/** The default lifetime of a cached key or endpoint, 5 minutes, matching the Go and Python
 * resolvers. It bounds how stale a key's revocation answer can be. */
export const DEFAULT_KEY_TTL_MS = 300_000;

/** positiveOr reads a duration option: `value` when it is a positive number, `fallback`
 * when it is absent, zero, negative or NaN. */
export function positiveOr(value: number | undefined, fallback: number): number {
	return value !== undefined && value > 0 ? value : fallback;
}
