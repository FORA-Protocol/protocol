import assert from "node:assert/strict";
import { test } from "node:test";
import { addedSections, sectionsOf } from "./prose-list.mjs";

test("an entry the base does not hold is added, and a swap shows the new entry", () => {
	assert.deepEqual(addedSections(["p#a", "p#b"], ["p#a"]), []);
	assert.deepEqual(addedSections(["p#a", "p#b"], ["p#a", "p#b", "p#c"]), ["p#c"]);
	assert.deepEqual(addedSections(["p#a", "p#b"], ["p#a", "p#c"]), ["p#c"]);
});

test("a list file without a sections array is refused", () => {
	assert.deepEqual(sectionsOf('{"sections": ["p#a"]}'), ["p#a"]);
	assert.throws(() => sectionsOf('{"ignore": []}'), /sections/);
});
