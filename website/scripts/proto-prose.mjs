#!/usr/bin/env node
// The reference-page prose gate's scanner (scripts/gates/gate-proto-prose.sh).
//
// A section of a proto reference page (reference/proto-*.mdx) whose directive would
// render the element's proto comment must hold nothing beside it but "See ..."
// pointers; prose there would be a second statement of what the proto says. This prints
// every section that holds such prose as a finding, with the decision the site plugin
// itself takes (plugins/proto-section.mjs, sectionsWithProse), so the gate's baseline lists
// the sections that kept prose from before that rule, and the list only shrinks.
//
// The report is {"checked": [paths], "diagnostics": [{path, line, code, message}]}, the
// shape website/scripts/astro-check.mjs prints, with paths relative to the repository
// root and the 1-based line of the section's heading. Exit 1 when it reports a finding.
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { directiveFromMarkdown } from "mdast-util-directive";
import { fromMarkdown } from "mdast-util-from-markdown";
import { directive } from "micromark-extension-directive";
import { REFERENCE_DIR, REFERENCE_FILE, sectionsWithProse } from "../plugins/proto-section.mjs";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const dir = fileURLToPath(REFERENCE_DIR);
// The page's frontmatter is not markdown: blank it, keeping its lines, so line numbers hold.
const FRONTMATTER = /^---\n[\s\S]*?\n---\n/;

/** @type {string[]} */
const checked = [];
/** @type {{ path: string, line: number, code: string, message: string }[]} */
const diagnostics = [];
for (const name of readdirSync(dir)
	.filter((n) => REFERENCE_FILE.test(n))
	.sort()) {
	const file = path.join(dir, name);
	const relative = path.relative(repo, file).split(path.sep).join("/");
	const source = readFileSync(file, "utf8").replace(FRONTMATTER, (m) => "\n".repeat(m.split("\n").length - 1));
	const tree = fromMarkdown(source, { extensions: [directive()], mdastExtensions: [directiveFromMarkdown()] });
	checked.push(relative);
	for (const { key, heading } of sectionsWithProse(tree, file)) {
		diagnostics.push({
			path: relative,
			line: heading?.position?.start.line ?? 1,
			code: "proto-prose",
			message: `section ${key} holds prose beside the proto comment its directive would render`,
		});
	}
}
// Set the exit code rather than exit, so a piped report is written in full first.
process.stdout.write(JSON.stringify({ checked, diagnostics }));
process.exitCode = diagnostics.length ? 1 : 0;
