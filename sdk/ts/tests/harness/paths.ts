// Paths in the TypeScript SDK's tree, the source files there, and the walk the SDK's
// structural guards share.

import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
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

// The walk the structural guards share (no-environment-reads.guard.test.ts and
// no-sdk-patching.guard.test.ts): a guard reads every file under its root with a
// TypeScript or JavaScript extension except a path its exemption table names with a
// reason, and fails on an exemption that matches no path. `scan` does the walk and keeps
// that count, so both guards apply one exemption rule.

/** The extensions a guard reads: .ts, .tsx, .mts, .cts, .js, .jsx, .mjs and .cjs. */
export const SOURCE = /\.(?:[mc]?[jt]s|[jt]sx)$/;

/** One path a guard does not read, as a regular expression over the slash-separated path
 * relative to the guard's root (a directory's path ends with "/"), and the reason. */
export interface Exemption {
	readonly pattern: RegExp;
	readonly reason: string;
}

/** The exemption of `exemptions` that covers `path`, or undefined. */
export function exemptionOf(exemptions: readonly Exemption[], path: string): RegExp | undefined {
	return exemptions.find(({ pattern }) => pattern.test(path))?.pattern;
}

/** What a guard found under its root: each file with findings, by its relative path, and
 * the pattern of each exemption that covered no path. */
export interface Scan {
	readonly offenders: ReadonlyArray<readonly [string, string[]]>;
	readonly unused: string[];
	readonly files: number;
}

/** Walks `root`, skipping every path an exemption covers, and runs `findings` on each
 * source file left; `findings` takes the file's text and its path. */
export function scan(
	root: string,
	exemptions: readonly Exemption[],
	findings: (source: string, path: string) => string[],
): Scan {
	const used = new Set<RegExp>();
	const walk = (dir: string): string[] =>
		readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
			const path = join(dir, entry.name);
			const rel = relative(root, path).split("\\").join("/") + (entry.isDirectory() ? "/" : "");
			const exemption = exemptionOf(exemptions, rel);
			if (exemption !== undefined) {
				used.add(exemption);
				return [];
			}
			if (entry.isDirectory()) return walk(path);
			return SOURCE.test(entry.name) ? [path] : [];
		});
	const files = walk(root);
	const offenders = files
		.map((path) => [relative(root, path).split("\\").join("/"), findings(readFileSync(path, "utf8"), path)] as const)
		.filter(([, found]) => found.length > 0);
	const unused = exemptions.filter(({ pattern }) => !used.has(pattern)).map(({ pattern }) => String(pattern));
	return { offenders, unused, files: files.length };
}
