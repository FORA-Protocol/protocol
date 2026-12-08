// proto-section: a section of a proto reference page (reference/proto-*.mdx) shows a
// message, enum or service as the proto states it. Its directive renders the element's
// own leading comment above the table, so the page never retypes that comment by hand.
// A section whose directive renders the comment holds nothing else but the directive and
// "See ..." pointers: any other prose there would be a second statement of what the proto
// says, and the build fails on it. A section that still carries hand-written prose marks
// its directive `nodoc`, which renders the table alone. Guide pages render tables alone.

import { fromMarkdown } from "mdast-util-from-markdown";
import { visit } from "unist-util-visit";

const REFERENCE_PAGE = /(^|\/)reference\/proto-[^/]+\.mdx$/;
const DOCUMENTED = new Set(["proto-message", "proto-enum", "proto-service"]);
// A comment line made only of "=" or "-" is a banner that separates sections of the
// proto file, not part of the element's description.
const BANNER = /^\s*[=-]{3,}\s*$/;
// A pointer is one sentence that starts with "See" and links somewhere.
const POINTER = /^See [^.]*(\.[^\s.][^.]*)*\.?$/;

/**
 * Whether `node` is a proto directive whose element comment renders above its table.
 * @param {import("mdast").Nodes} node
 * @param {string} path
 */
export function rendersComment(node, path) {
	if (node.type !== "leafDirective" || !DOCUMENTED.has(node.name)) return false;
	return REFERENCE_PAGE.test(path) && !("nodoc" in (node.attributes ?? {}));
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
 * Fail when a reference-page section whose directive renders the element comment also
 * holds prose other than "See ..." pointers.
 * @param {import("mdast").Root} tree
 * @param {string} path
 */
export function checkSections(tree, path) {
	if (!REFERENCE_PAGE.test(path)) return;
	/** @type {import("mdast").RootContent[][]} */
	const sections = [[]];
	for (const node of tree.children) {
		if (node.type === "heading") sections.push([node]);
		else sections.at(-1)?.push(node);
	}
	for (const [heading, ...body] of sections) {
		if (!body.some((n) => rendersComment(n, path))) continue;
		const prose = body.filter((n) => !(n.type === "leafDirective" && DOCUMENTED.has(n.name)) && !isPointer(n));
		if (prose.length) {
			throw new Error(
				`${path}: section "${heading ? plainText(heading) : "(top)"}" restates the proto comment its directive ` +
					`renders. Move the text into the proto comment, keep only a "See ..." pointer, or mark the ` +
					`directive nodoc.`,
			);
		}
	}
}
