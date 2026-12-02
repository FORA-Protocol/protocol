// Read TypeScript and JavaScript sources with the TypeScript compiler's own parser and
// print where each one's comments and literals are. scripts/gates/lexers.py runs it
// for the inline-suppression gate, so the gate reads a suppression form only where
// the compiler finds a comment, never inside a string, template or regular
// expression literal. The comments are the ranges tsc reads its own directives from:
// the leading and trailing comment ranges of every token the parser produces, JSDoc
// comments included and never entered.
//
// Input, on stdin: a JSON array of {"name": path, "text": source}. The compiler
// infers the script kind from the name: .js and .mjs are JavaScript, and any other
// name, .ts and .astro included, is TypeScript.
// Output, on stdout: a JSON array, in the same order, of {"name": path, "comments":
// [[start, end], ...], "literals": [[start, end], ...]}, each span in UTF-16 code
// units, as JavaScript strings index them; lexers.py turns spans into lines.
//
// Exit: 0, or 2, with each diagnostic on stderr, when a source has a syntax error:
// every file in scope parses, so the gate refuses one that does not.
//
// The typescript package is pinned in scripts/gates/package.json.

import ts from "typescript";

/** @typedef {{ name: string, text: string }} Source */
/** @typedef {[number, number]} Span */
/** @typedef {{ name: string, comments: Span[], literals: Span[] }} Spans */

const LITERALS = new Set([
	ts.SyntaxKind.StringLiteral,
	ts.SyntaxKind.NoSubstitutionTemplateLiteral,
	ts.SyntaxKind.TemplateHead,
	ts.SyntaxKind.TemplateMiddle,
	ts.SyntaxKind.TemplateTail,
	ts.SyntaxKind.RegularExpressionLiteral,
]);

/**
 * Each token of the parsed file, the end-of-file token included. A token is a leaf,
 * and a JSDoc node is not entered: its text is a comment, which the comment ranges
 * of the token it documents already cover.
 *
 * @param {ts.Node} node
 * @param {ts.SourceFile} file
 * @returns {Generator<ts.Node>}
 */
function* tokens(node, file) {
	if (node.kind <= ts.SyntaxKind.LastToken) {
		yield node;
		return;
	}
	for (const child of node.getChildren(file)) {
		if (!ts.isJSDoc(child)) yield* tokens(child, file);
	}
}

/**
 * The syntax errors of `source`, one message per line, or none.
 *
 * @param {Source} source
 * @returns {string[]}
 */
function syntaxErrors({ name, text }) {
	const options = { reportDiagnostics: true, fileName: name };
	const found = ts.transpileModule(text, options).diagnostics ?? [];
	return found.map((d) => {
		const at = d.file?.getLineAndCharacterOfPosition(d.start ?? 0);
		const where = at ? `${at.line + 1}:${at.character + 1}` : "";
		return `${name}:${where}: ${ts.flattenDiagnosticMessageText(d.messageText, " ")}`;
	});
}

/**
 * @param {Source} source
 * @returns {Spans}
 */
function spans({ name, text }) {
	const file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true);
	/** @type {Map<number, Span>} */
	const comments = new Map();
	/** @type {Span[]} */
	const literals = [];
	for (const token of tokens(file, file)) {
		if (LITERALS.has(token.kind)) literals.push([token.getStart(file), token.end]);
		const around = [
			...(ts.getLeadingCommentRanges(text, token.pos) ?? []),
			...(ts.getTrailingCommentRanges(text, token.end) ?? []),
		];
		for (const range of around) comments.set(range.pos, [range.pos, range.end]);
	}
	return { name, comments: [...comments.values()], literals };
}

/** @type {Buffer[]} */
const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
/** @type {Source[]} */
const sources = JSON.parse(Buffer.concat(chunks).toString("utf8"));
const errors = sources.flatMap(syntaxErrors);
if (errors.length > 0) {
	process.stderr.write(`${errors.join("\n")}\n`);
	process.exit(2);
}
process.stdout.write(JSON.stringify(sources.map(spans)));
