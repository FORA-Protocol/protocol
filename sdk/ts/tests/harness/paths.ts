// Paths in the TypeScript SDK's tree, the source files there, and the walk the SDK's
// structural guards share.

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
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

/** Every file under `root`, at any depth and in directory order, as its slash-separated path
 * relative to `root`. A path `skip` accepts is left out, and so is everything under a
 * directory it accepts; a directory's path ends with "/". */
function* filesUnder(root: string, skip: (rel: string) => boolean = () => false): Generator<string> {
	function* walk(prefix: string): Generator<string> {
		for (const entry of readdirSync(join(root, prefix), { withFileTypes: true })) {
			const rel = `${prefix}${entry.name}${entry.isDirectory() ? "/" : ""}`;
			if (skip(rel)) continue;
			if (entry.isDirectory()) yield* walk(rel);
			else yield rel;
		}
	}
	yield* walk("");
}

/** The .ts files under `dir` of sdk/ts, at any depth and test files left out, as paths
 * relative to sdk/ts. */
export function sourcesUnder(dir: string): string[] {
	return [...filesUnder(here(`../${dir}`))]
		.filter((rel) => rel.endsWith(".ts") && !rel.endsWith(".test.ts"))
		.map((rel) => `${dir}/${rel}`);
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
	const exempt = (rel: string): boolean => {
		const exemption = exemptionOf(exemptions, rel);
		if (exemption !== undefined) used.add(exemption);
		return exemption !== undefined;
	};
	const files = [...filesUnder(root, exempt)].filter((rel) => SOURCE.test(rel));
	const offenders = files
		.map((rel) => {
			const path = join(root, rel);
			return [rel, findings(readFileSync(path, "utf8"), path)] as const;
		})
		.filter(([, found]) => found.length > 0);
	const unused = exemptions.filter(({ pattern }) => !used.has(pattern)).map(({ pattern }) => String(pattern));
	return { offenders, unused, files: files.length };
}

/** A source file and what a structural guard holds it to: patterns that must be absent (the
 * defect), and patterns that must be present (the fix). A string pattern is a substring and a
 * regular expression is tested against the source. */
export interface SiteGuard {
	/** Path relative to sdk/ts, for example "src/verify.ts". */
	readonly file: string;
	readonly forbidden: readonly (string | RegExp)[];
	readonly required: readonly (string | RegExp)[];
}

const found = (pattern: string | RegExp, source: string): boolean =>
	typeof pattern === "string" ? source.includes(pattern) : pattern.test(source);

/** One message per violation of `guard` in `source`: a forbidden pattern it holds, called
 * `forbidden` in the message, and a required pattern it lacks, called `required`. Pure, so a
 * guard's own tests run it over synthetic source. */
export function siteViolations(
	source: string,
	guard: SiteGuard,
	label: { forbidden: string; required: string },
): string[] {
	return [
		...guard.forbidden.filter((p) => found(p, source)).map((p) => `${guard.file}: forbidden ${label.forbidden} ${p}`),
		...guard.required.filter((p) => !found(p, source)).map((p) => `${guard.file}: missing ${label.required} ${p}`),
	];
}
