// Paths in the TypeScript SDK's tree, and the source files there.

import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/** The absolute path of `p`, relative to sdk/ts/tests: how a probe names its imports. */
export const here = (p: string): string => fileURLToPath(new URL(p, new URL("../", import.meta.url)));

/** The repository root, with a trailing separator. */
export const REPO_ROOT = here("../../../");

/** The parsed JSON file at `rel`, relative to the repository root. */
export function repoJson(rel: string): unknown {
	return JSON.parse(readFileSync(`${REPO_ROOT}${rel}`, "utf8"));
}

/** The text of the file at `rel`, relative to sdk/ts. */
export function sourceText(rel: string): string {
	return readFileSync(here(`../${rel}`), "utf8");
}

/** The .ts files under `dir` of sdk/ts, at any depth and test files left out, as paths
 * relative to sdk/ts. */
export function sourcesUnder(dir: string): string[] {
	const out: string[] = [];
	for (const e of readdirSync(here(`../${dir}`), { withFileTypes: true })) {
		if (e.isDirectory()) out.push(...sourcesUnder(`${dir}/${e.name}`));
		else if (e.isFile() && e.name.endsWith(".ts") && !e.name.endsWith(".test.ts")) out.push(`${dir}/${e.name}`);
	}
	return out;
}
