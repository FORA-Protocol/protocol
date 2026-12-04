// Typed mdast fixtures shared by the plugin suites. It is not a test: a suite imports
// it, and it imports no test module.

import { visit } from "unist-util-visit";
import { VFile } from "vfile";

/** @import {} from "mdast-util-directive" */
/** @typedef {import("mdast").Root} Root */
/** @typedef {import("mdast").PhrasingContent} Phrasing */

/**
 * A root holding one paragraph of `children`.
 * @param {...Phrasing} children
 * @returns {Root}
 */
export const para = (...children) => ({ type: "root", children: [{ type: "paragraph", children }] });

/**
 * A text node.
 * @param {string} value
 * @returns {import("mdast").Text}
 */
export const t = (value) => ({ type: "text", value });

/**
 * An inline code node.
 * @param {string} value
 * @returns {import("mdast").InlineCode}
 */
export const code = (value) => ({ type: "inlineCode", value });

/**
 * A root holding one leaf directive, as `::name{attributes}` parses.
 * @param {string} name
 * @param {Record<string, string>} attributes
 * @returns {Root}
 */
export const leafDirective = (name, attributes) => ({
	type: "root",
	children: [{ type: "leafDirective", name, attributes, children: [] }],
});

/**
 * The file a plugin reads its page name from.
 * @param {string} path
 * @returns {VFile}
 */
export const file = (path) => new VFile({ path });

/**
 * The value of every text node in the tree, in document order.
 * @param {Root} tree
 * @returns {string[]}
 */
export function texts(tree) {
	/** @type {string[]} */
	const values = [];
	visit(tree, "text", (n) => {
		values.push(n.value);
	});
	return values;
}

/**
 * The url of every link in the tree, in document order.
 * @param {Root} tree
 * @returns {string[]}
 */
export function links(tree) {
	/** @type {string[]} */
	const urls = [];
	visit(tree, "link", (n) => {
		urls.push(n.url);
	});
	return urls;
}
