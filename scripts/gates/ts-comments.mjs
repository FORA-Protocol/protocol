// Read TypeScript and JavaScript sources with the TypeScript compiler's own parser and
// print, for each one, its comments and its code. scripts/gates/lexers.py runs it
// for the inline-suppression gate, so the gate reads a suppression form only
// where the compiler finds a comment, never inside a string, template or regular
// expression literal. The comments are the ranges tsc reads its own directives from:
// the leading and trailing comment ranges of every token the parser produces.
//
// Input, on stdin: a JSON array of {"name": path, "text": source}; a name ending in
// .js or .mjs is parsed as JavaScript, any other as TypeScript.
// Output, on stdout: a JSON array, in the same order, of {"name": path, "comments":
// [{"line": line, "text": text}, ...], "code": text}. A comment that spans lines is
// one entry per line, each with its 1-based line number. "code" is the source with
// every comment and every string, template and regular expression literal replaced
// by spaces, newlines kept, so its lines are the source's lines.
//
// The typescript package is pinned in scripts/gates/package.json.

import ts from "typescript";

/** @typedef {{ name: string, text: string }} Source */
/** @typedef {{ line: number, text: string }} Comment */
/** @typedef {{ name: string, comments: Comment[], code: string }} Lexed */

const LITERALS = new Set([
	ts.SyntaxKind.StringLiteral,
	ts.SyntaxKind.NoSubstitutionTemplateLiteral,
	ts.SyntaxKind.TemplateHead,
	ts.SyntaxKind.TemplateMiddle,
	ts.SyntaxKind.TemplateTail,
	ts.SyntaxKind.RegularExpressionLiteral,
]);

/**
 * @param {string} name
 * @returns {ts.ScriptKind}
 */
function scriptKind(name) {
	return /\.m?js$/.test(name) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
}

/**
 * Each token of the parsed file, the end-of-file token included.
 *
 * @param {ts.Node} node
 * @param {ts.SourceFile} file
 * @returns {Generator<ts.Node>}
 */
function* tokens(node, file) {
	const children = node.getChildren(file);
	if (children.length === 0) {
		yield node;
		return;
	}
	for (const child of children) {
		yield* tokens(child, file);
	}
}

/**
 * @param {Source} source
 * @returns {Lexed}
 */
function lex({ name, text }) {
	const file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, scriptKind(name));
	const blanked = text.split("");
	/**
	 * @param {number} start
	 * @param {number} end
	 */
	const blank = (start, end) => {
		for (let i = start; i < end; i++) {
			if (blanked[i] !== "\n") blanked[i] = " ";
		}
	};
	/** @type {Map<number, ts.CommentRange>} */
	const ranges = new Map();
	for (const token of tokens(file, file)) {
		if (LITERALS.has(token.kind)) blank(token.getStart(file), token.end);
		const around = [
			...(ts.getLeadingCommentRanges(text, token.pos) ?? []),
			...(ts.getTrailingCommentRanges(text, token.end) ?? []),
		];
		for (const range of around) ranges.set(range.pos, range);
	}
	/** @type {Comment[]} */
	const comments = [];
	for (const range of [...ranges.values()].sort((a, b) => a.pos - b.pos)) {
		blank(range.pos, range.end);
		const line = file.getLineAndCharacterOfPosition(range.pos).line + 1;
		text
			.slice(range.pos, range.end)
			.split("\n")
			.forEach((part, i) => {
				comments.push({ line: line + i, text: part });
			});
	}
	return { name, comments, code: blanked.join("") };
}

/** @type {Buffer[]} */
const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
/** @type {Source[]} */
const sources = JSON.parse(Buffer.concat(chunks).toString("utf8"));
process.stdout.write(JSON.stringify(sources.map(lex)));
