#!/usr/bin/env node
import { execFileSync } from "node:child_process";
// The prose list only shrinks.
//
// proto-section-prose.json lists the reference-page sections that keep hand-written
// prose beside the proto comment their directive would render. The plugin fails the build
// on an entry whose section has no prose left or does not exist, so entries leave the list.
// This check makes sure none join it: it compares the list with the list at the merge base
// with the base branch, as the gate baselines are compared, and fails on any entry the base
// does not hold. A swap (one entry out, another in) fails too.
//
//   node scripts/prose-list.mjs check --base-ref REF
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const WEBSITE = dirname(dirname(fileURLToPath(import.meta.url)));
const LIST = "website/proto-section-prose.json";

/**
 * The sections a list file names.
 * @param {string} json
 * @returns {string[]}
 */
export function sectionsOf(json) {
	const sections = JSON.parse(json).sections;
	if (!Array.isArray(sections)) throw new Error(`${LIST} must hold a "sections" array`);
	return sections;
}

/**
 * The entries of `current` that `base` does not hold.
 * @param {string[]} base
 * @param {string[]} current
 */
export function addedSections(base, current) {
	const known = new Set(base);
	return current.filter((s) => !known.has(s));
}

/** @param {string[]} args */
function git(args) {
	return execFileSync("git", args, { cwd: WEBSITE, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

/** @param {string} baseRef */
function check(baseRef) {
	const mergeBase = git(["merge-base", "HEAD", baseRef]).trim();
	const current = sectionsOf(readFileSync(join(WEBSITE, "proto-section-prose.json"), "utf8"));
	let base;
	try {
		base = sectionsOf(git(["show", `${mergeBase}:${LIST}`]));
	} catch {
		console.log(`prose-list: the merge base with ${baseRef} carries no ${LIST} yet; nothing to compare`);
		return 0;
	}
	const added = addedSections(base, current);
	if (added.length) {
		console.error(`::error::${LIST} gained entries since the merge base with ${baseRef}; the list only shrinks:`);
		for (const s of added) console.error(`  ${s}`);
		return 1;
	}
	console.log(`prose-list: clean — ${current.length} entries, none added since the merge base`);
	return 0;
}

// Only dispatch when run directly; prose-list.test.mjs imports the named exports.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	const [cmd, flag, ref] = process.argv.slice(2);
	if (cmd === "check" && flag === "--base-ref" && ref) process.exit(check(ref));
	console.error("usage: node scripts/prose-list.mjs check --base-ref REF");
	process.exit(2);
}
