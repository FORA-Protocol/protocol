// The ::profile-filters directive renders the profile's filter table from its filter
// schema, and fails the build when it cannot.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { visit } from "unist-util-visit";
import { VFile } from "vfile";
import { loadProfileFilters } from "./profile-schema.mjs";
import remarkProfile, { filterTableNodes } from "./remark-profile.mjs";

// cellText is a cell's text, with inline code as its bare value.
/** @param {import("mdast").Nodes} node */
const cellText = (node) => {
	let s = "";
	visit(node, (n) => {
		if (n.type === "text" || n.type === "inlineCode") s += n.value;
	});
	return s;
};
/** @param {import("mdast").Root} tree */
const run = (tree) => {
	remarkProfile()(tree, new VFile({ path: "test.mdx" }));
	return tree;
};
/**
 * @param {Record<string, string>} attributes
 * @returns {import("mdast").Root}
 */
const directive = (attributes) => ({
	type: "root",
	children: [{ type: "leafDirective", name: "profile-filters", attributes, children: [] }],
});

// rows returns the rendered table as { key: [type, required, description] }.
/**
 * @param {import("mdast").Root} tree
 * @returns {Record<string, string[]>}
 */
function rows(tree) {
	/** @type {Record<string, string[]>} */
	const out = {};
	visit(tree, "tableRow", (row, index) => {
		if (index === 0) return; // the header
		const [key = "", ...rest] = row.children.map((c) => cellText(c));
		out[key] = rest;
	});
	return out;
}

/**
 * cells returns the type, required and description cells of one row.
 * @param {Record<string, string[]>} r
 * @param {string} key
 * @returns {[string, string, string]}
 */
function cells(r, key) {
	const row = r[key];
	assert.ok(row && row.length === 3, `${key} has a row of three cells`);
	return /** @type {[string, string, string]} */ (row);
}

const schemaFile = new URL("../../schemas/music/v1/music-v1.search-filters.schema.json", import.meta.url);
const schema = JSON.parse(readFileSync(schemaFile, "utf8"));

test("profile-filters renders one row per key of the filter schema, in its order", () => {
	const tree = run(directive({ profile: "fora-music-v1" }));
	/** @type {string[] | undefined} */
	let header;
	visit(tree, "tableRow", (row, index) => {
		if (index === 0) header = row.children.map((c) => cellText(c));
	});
	assert.deepEqual(header, ["Key", "Type", "Required", "Description"]);
	assert.deepEqual(Object.keys(rows(tree)), Object.keys(schema.properties));
	assert.equal(Object.keys(schema.properties).length, 23);
});

test("the type, the array rule and the examples come from the schema", () => {
	const r = rows(run(directive({ profile: "fora-music-v1" })));
	assert.deepEqual(cells(r, "music.genre").slice(0, 2), ["label or label[]", "Optional"]);
	assert.deepEqual(cells(r, "music.isrc").slice(0, 2), ["string or string[]", "Optional"]);
	assert.equal(cells(r, "music.vocals")[0], "boolean");
	assert.equal(cells(r, "music.bpm_range")[0], "string");
	assert.match(cells(r, "music.genre")[2], /An array must not be empty\. Example: "cinematic", \["jazz", "blues"\]\.$/);
	assert.match(cells(r, "music.vocals")[2], /Example: false\.$/);
	assert.doesNotMatch(cells(r, "music.vocals")[2], /An array/);
	assert.match(cells(r, "music.release_date_range")[2], /Example: "2015\/2019", "2020-06\/", "\/1999-12-31"\.$/);
});

test("an unknown profile fails the build", () => {
	assert.throws(() => run(directive({ profile: "fora-nosuch-v1" })), /unknown profile "fora-nosuch-v1"/);
});

test("a directive without a profile fails the build", () => {
	assert.throws(() => run(directive({})), /needs a profile/);
});

test("a key the table cannot describe fails the build, naming it", () => {
	const music = loadProfileFilters()["fora-music-v1"];
	assert.ok(music, "the music filter profile loads");
	const { labelPattern } = music;
	/** @param {Record<string, unknown>} props */
	const doc = (props) => ({ doc: { type: "object", additionalProperties: false, properties: props }, labelPattern });
	assert.throws(
		() => filterTableNodes("p", doc({ "music.x": { type: "object", description: "x" } })),
		/music\.x: type/,
	);
	assert.throws(() => filterTableNodes("p", doc({ "music.x": { type: "string" } })), /music\.x has no description/);
	assert.throws(
		() =>
			filterTableNodes(
				"p",
				doc({
					"music.x": { type: ["string", "array"], pattern: labelPattern, items: { type: "string" }, description: "x" },
				}),
			),
		/music\.x: a single value and an array item must have the same rule/,
	);
	assert.throws(
		() => filterTableNodes("p", { doc: { type: "object", properties: { "music.x": {} } }, labelPattern }),
		/additionalProperties false/,
	);
});
