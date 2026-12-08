import assert from "node:assert/strict";
import { test } from "node:test";
import remarkMermaid from "./remark-mermaid.mjs";

/** @param {import("mdast").Root} tree */
const run = (tree) => {
	remarkMermaid()(tree);
	return tree;
};
/**
 * @param {string} lang
 * @param {string} value
 * @returns {import("mdast").Root}
 */
const code = (lang, value) => ({ type: "root", children: [{ type: "code", lang, value }] });
/**
 * The only child of the tree.
 * @param {import("mdast").Root} tree
 */
const only = (tree) => {
	const [node] = tree.children;
	assert.ok(node, "the tree keeps its one child");
	return node;
};

test("a mermaid block becomes a placeholder carrying its source", () => {
	const node = only(run(code("mermaid", "graph LR\n  A --> B")));
	assert.equal(node.type, "html");
	assert.ok("value" in node);
	assert.equal(node.value, '<div class="mermaid" data-content="graph LR\n  A --&gt; B" data-status="loading"></div>');
});

test("quotes and markup in labels are escaped inside the attribute", () => {
	const node = only(run(code("mermaid", "A[\"<b>x</b> & 'y'\"]")));
	assert.ok("value" in node);
	assert.match(node.value, /data-content="A\[&quot;&lt;b&gt;x&lt;\/b&gt; &amp; &#39;y&#39;&quot;\]"/);
});

test("other code blocks are left alone", () => {
	const node = only(run(code("js", "a --> b")));
	assert.deepEqual(node, { type: "code", lang: "js", value: "a --> b" });
});
