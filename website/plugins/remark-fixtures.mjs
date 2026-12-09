// Typed mdast fixtures shared by the plugin suites. It is not a test: a suite imports
// it, and it imports no test module.

import { visit } from "unist-util-visit";
import { VFile } from "vfile";

/** @import {} from "mdast-util-directive" */
/** @typedef {import("mdast").Root} Root */
/** @typedef {import("mdast").PhrasingContent} Phrasing */

/**
 * A root holding `children`.
 * @param {...import("mdast").RootContent} children
 * @returns {Root}
 */
export const root = (...children) => ({ type: "root", children });

/**
 * A paragraph of `children`.
 * @param {...Phrasing} children
 * @returns {import("mdast").Paragraph}
 */
export const paragraph = (...children) => ({ type: "paragraph", children });

/**
 * A root holding one paragraph of `children`.
 * @param {...Phrasing} children
 * @returns {Root}
 */
export const para = (...children) => root(paragraph(...children));

/**
 * A heading of `value` at `depth`.
 * @param {string} value
 * @param {1 | 2 | 3 | 4 | 5 | 6} [depth]
 * @returns {import("mdast").Heading}
 */
export const heading = (value, depth = 3) => ({ type: "heading", depth, children: [t(value)] });

/**
 * A link to `url` over `children`.
 * @param {string} url
 * @param {...Phrasing} children
 * @returns {import("mdast").Link}
 */
export const link = (url, ...children) => ({ type: "link", url, children });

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
 * A leaf directive, as `::name{attributes}` parses.
 * @param {string} name
 * @param {Record<string, string>} attributes
 * @returns {import("mdast-util-directive").LeafDirective}
 */
export const directive = (name, attributes) => ({ type: "leafDirective", name, attributes, children: [] });

/**
 * A root holding one leaf directive, as `::name{attributes}` parses.
 * @param {string} name
 * @param {Record<string, string>} attributes
 * @returns {Root}
 */
export const leafDirective = (name, attributes) => root(directive(name, attributes));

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
