// The loose readers of a decoded JSON value, which the rule modules use before any schema has vouched
// for its shape: each answers a safe default rather than throwing.

export type Obj = Record<string, unknown>;

export function asObj(v: unknown): Obj | undefined {
	return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : undefined;
}

export function asArr(v: unknown): unknown[] {
	return Array.isArray(v) ? v : [];
}

export function str(v: unknown): string {
	return typeof v === "string" ? v : "";
}
