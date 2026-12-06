// The loose readers of a decoded JSON value, which the rule modules use before any schema has vouched
// for its shape: each answers a safe default rather than throwing.

export type Obj = Record<string, unknown>;

/** Whether `v` is a JSON object: not null, not an array. */
export function isRecord(v: unknown): v is Obj {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function asObj(v: unknown): Obj | undefined {
	return isRecord(v) ? v : undefined;
}

export function asArr(v: unknown): unknown[] {
	return Array.isArray(v) ? v : [];
}

export function str(v: unknown): string {
	return typeof v === "string" ? v : "";
}
