// proto-section: a section of a proto reference page shows a message, enum or service as
// the proto states it. Its directive renders the element's own leading comment above the
// table, so the page never retypes that comment by hand. A section whose directive
// renders the comment holds nothing else but the directive and "See ..." pointers: any
// other prose there would be a second statement of what the proto says, and the build
// fails on it. The sections that kept hand-written prose from before this rule are listed
// in proto-section-prose.json; their directives render the table alone, and a listed
// section that no longer has prose, or no longer exists, fails the build, and
// scripts/prose-list.mjs fails on an entry the merge base does not hold, so the list only
// shrinks. Guide pages render tables alone.

import { readFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import GithubSlugger from "github-slugger";
import { fromMarkdown } from "mdast-util-from-markdown";
import { visit } from "unist-util-visit";

/** The directory of the proto reference pages, and the name of each page in it. */
export const REFERENCE_DIR = new URL("../src/content/docs/reference/", import.meta.url);
export const REFERENCE_FILE = /^proto-.*\.mdx$/;

const PROSE_LIST = new URL("../proto-section-prose.json", import.meta.url);
const DOCUMENTED = new Set(["proto-message", "proto-enum", "proto-service"]);
// A comment line made only of "=" or "-" is a banner that separates sections of the
// proto file, not part of the element's description.
const BANNER = /^\s*[=-]{3,}\s*$/;
// A pointer is one sentence that starts with "See" and links somewhere.
const POINTER = /^See [^.]*(\.[^\s.][^.]*)*\.?$/;

/** @param {string} path */
const isReferencePage = (path) =>
	resolve(dirname(path)) === resolve(fileURLToPath(REFERENCE_DIR)) && REFERENCE_FILE.test(basename(path));

/**
 * The sections that keep hand-written prose, as "<page>#<heading slug>".
 * @returns {Set<string>}
 */
export function proseSections() {
	return new Set(JSON.parse(readFileSync(fileURLToPath(PROSE_LIST), "utf8")).sections);
}

/**
 * The slugs of one page's headings, in order, as Starlight writes them: one slugger per
 * page, so a heading repeated on the same page gets a numbered slug and one repeated on
 * another page does not.
 * @param {string[]} headings
 */
export function pageSlugs(headings) {
	const slugger = new GithubSlugger();
	return headings.map((h) => slugger.slug(h));
}

/** @param {import("mdast").Nodes} node */
const isDocumented = (node) => node.type === "leafDirective" && DOCUMENTED.has(node.name);

// Any proto directive renders from the descriptor (::proto-vocab included), so none of
// them is hand-written prose.
/** @param {import("mdast").Nodes} node */
const isRendered = (node) => node.type === "leafDirective" && node.name.startsWith("proto-");

/**
 * Whether `node` is a proto directive whose element comment renders above its table.
 * @param {import("mdast").Nodes} node
 * @param {string} path
 * @param {Set<import("mdast").Nodes>} tableOnly the directives prepareSections returned
 */
export function rendersComment(node, path, tableOnly) {
	return isDocumented(node) && isReferencePage(path) && !tableOnly.has(node);
}

/**
 * The mdast nodes of an element's leading comment: one space of comment indentation and
 * the banner lines removed, parsed as markdown. Raw HTML in a comment stays text.
 * @param {string} comment
 * @returns {import("mdast").RootContent[]}
 */
export function commentNodes(comment) {
	const md = comment
		.split("\n")
		.filter((line) => !BANNER.test(line))
		.map((line) => line.replace(/^ /, ""))
		.join("\n");
	const root = fromMarkdown(md);
	visit(root, "html", (node, index, parent) => {
		if (parent && index != null) parent.children[index] = { type: "text", value: node.value };
	});
	return root.children;
}

/**
 * The text of a node's text and inline-code descendants, trimmed.
 * @param {import("mdast").Nodes} node
 */
export function plainText(node) {
	let s = "";
	visit(node, (n) => {
		if (n.type === "text" || n.type === "inlineCode") s += n.value;
	});
	return s.trim();
}

/** @param {import("mdast").RootContent} node */
const isPointer = (node) =>
	node.type === "paragraph" && node.children.some((c) => c.type === "link") && POINTER.test(plainText(node));

/**
 * @typedef {object} Section
 * @property {string} key "<page>#<slug>", the slug as Starlight writes it
 * @property {import("mdast").Heading | undefined} heading
 * @property {import("mdast").RootContent[]} body the nodes after the heading
 */

/**
 * The page's sections that hold a proto directive.
 * @param {import("mdast").Root} tree
 * @param {string} page
 * @returns {Section[]}
 */
function directiveSections(tree, page) {
	const slugs = pageSlugs(tree.children.flatMap((n) => (n.type === "heading" ? [plainText(n)] : [])));
	/** @type {Section[]} */
	const sections = [{ key: `${page}#`, heading: undefined, body: [] }];
	for (const node of tree.children) {
		if (node.type === "heading")
			sections.push({ key: `${page}#${slugs[sections.length - 1]}`, heading: node, body: [] });
		else sections.at(-1)?.body.push(node);
	}
	return sections.filter((s) => s.body.some(isDocumented));
}

/**
 * The sections of a reference page that hold prose beside a directive that would render
 * the element's comment: prose other than "See ..." pointers.
 * @param {import("mdast").Root} tree
 * @param {string} path
 * @returns {Section[]}
 */
export function sectionsWithProse(tree, path) {
	if (!isReferencePage(path)) return [];
	return directiveSections(tree, basename(path, ".mdx")).filter(({ body }) =>
		body.some((n) => !isRendered(n) && !isPointer(n)),
	);
}

/**
 * Check one section against the list, and add a listed section's directives to `tableOnly`.
 * @param {{ key: string, body: import("mdast").RootContent[] }} section
 * @param {Set<string>} listed
 * @param {string} path
 * @param {Set<import("mdast").Nodes>} tableOnly
 */
function checkSection({ key, body }, listed, path, tableOnly) {
	const prose = body.some((n) => !isRendered(n) && !isPointer(n));
	if (!listed.has(key)) {
		if (prose) {
			throw new Error(
				`${path}: section ${key} restates the proto comment its directive renders. Move the text into the ` +
					`proto comment, or keep only a "See ..." pointer.`,
			);
		}
		return;
	}
	if (!prose) throw new Error(`${path}: ${key} has no prose left; remove it from proto-section-prose.json.`);
	for (const n of body) if (isDocumented(n)) tableOnly.add(n);
}

/**
 * On a reference page, return the directives of the listed sections, which render their
 * table alone, and fail on a section that restates its element's comment in prose, or on
 * a listed section that has no prose left or does not exist.
 * @param {import("mdast").Root} tree
 * @param {string} path
 * @param {Set<string>} listed
 * @returns {Set<import("mdast").Nodes>}
 */
export function prepareSections(tree, path, listed) {
	/** @type {Set<import("mdast").Nodes>} */
	const tableOnly = new Set();
	if (!isReferencePage(path)) return tableOnly;
	const page = basename(path, ".mdx");
	const sections = directiveSections(tree, page);
	for (const section of sections) checkSection(section, listed, path, tableOnly);
	const keys = new Set(sections.map((s) => s.key));
	const stale = [...listed].filter((k) => k.startsWith(`${page}#`) && !keys.has(k));
	if (stale.length) throw new Error(`${path}: proto-section-prose.json lists no such section: ${stale.join(", ")}.`);
	return tableOnly;
}
