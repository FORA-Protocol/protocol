// Read TypeScript, JavaScript and Astro sources with their own compilers and print
// where each one's comments and literals are. scripts/gates/lexers.py runs it for the
// inline-suppression gate, so the gate reads a suppression form only where a compiler
// finds a comment, never inside a string, template or regular expression literal.
// - TypeScript and JavaScript: the TypeScript parser. The comments are the ranges tsc
//   reads its own directives from: the leading and trailing comment ranges of every
//   token the parser produces, JSDoc comments included and never entered.
// - Astro: the Astro compiler, which `astro check` runs, finds the frontmatter and
//   each script element's code; each of those regions is parsed as TypeScript on its
//   own. The rest of the component, the template and its styles, is returned as
//   unread: no reader here reads it, and lexers.py says what is matched there.
//
// Input, on stdin: a JSON array of {"name": path, "language": "typescript",
// "javascript" or "astro", "text": source}, the language as scope.py assigns it.
// Output, on stdout: a JSON array, in the same order, of {"name": path, "comments":
// [[start, end], ...], "literals": [...], "unread": [...]}, each span in UTF-16 code
// units, as JavaScript strings index them; lexers.py turns spans into lines.
//
// Exit: 0, or 2, with each diagnostic on stderr, when a source or region has a syntax
// error: every file in scope parses, so the gate refuses one that does not.
//
// The typescript and @astrojs/compiler packages are pinned in scripts/gates/package.json.

import { parse, teardown } from "@astrojs/compiler";
import ts from "typescript";

/** @typedef {{ name: string, language: string, text: string }} Source */
/** @typedef {[number, number]} Span */
/** @typedef {{ comments: Span[], literals: Span[] }} Found */
/** @typedef {import("@astrojs/compiler/types").Node} AstroNode */

const LITERALS = new Set([
	ts.SyntaxKind.StringLiteral,
	ts.SyntaxKind.NoSubstitutionTemplateLiteral,
	ts.SyntaxKind.TemplateHead,
	ts.SyntaxKind.TemplateMiddle,
	ts.SyntaxKind.TemplateTail,
	ts.SyntaxKind.RegularExpressionLiteral,
]);
// The options of the one-file program syntaxErrors asks, and the host that serves it
// the file already parsed.
const PROGRAM = { noLib: true, noResolve: true, allowJs: true };
const host = ts.createCompilerHost(PROGRAM);
// The script types a browser runs as JavaScript; a script of another type is data.
const SCRIPT_TYPES = new Set(["", "module", "text/javascript", "application/javascript"]);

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
 * The syntax errors the parser found in `file`, through a program of that one file,
 * which reads no library and resolves no import.
 *
 * @param {ts.SourceFile} file
 * @returns {readonly ts.Diagnostic[]}
 */
function syntaxErrors(file) {
	host.getSourceFile = (name) => (name === file.fileName ? file : undefined);
	const program = ts.createProgram({ rootNames: [file.fileName], options: PROGRAM, host });
	return program.getSyntacticDiagnostics(file);
}

/**
 * Parse `text` as `kind` and return its comments and literals, or throw its syntax
 * errors, each as `name:line:column: message`.
 *
 * @param {string} name
 * @param {string} text
 * @param {ts.ScriptKind} kind
 * @returns {Found}
 */
function script(name, text, kind) {
	const file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, kind);
	const errors = syntaxErrors(file);
	if (errors.length > 0) {
		throw new SyntaxError(
			errors
				.map((d) => {
					const at = file.getLineAndCharacterOfPosition(d.start ?? 0);
					const message = ts.flattenDiagnosticMessageText(d.messageText, " ");
					return `${name}:${at.line + 1}:${at.character + 1}: ${message}`;
				})
				.join("\n"),
		);
	}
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
	return { comments: [...comments.values()], literals };
}

/**
 * The UTF-16 index of each UTF-8 byte offset of `text`, and of its end.
 *
 * @param {string} text
 * @returns {number[]}
 */
function fromBytes(text) {
	/** @type {number[]} */
	const table = [];
	for (let i = 0; i < text.length; i++) {
		const point = text.codePointAt(i) ?? 0;
		const bytes = Buffer.byteLength(String.fromCodePoint(point));
		for (let b = 0; b < bytes; b++) table.push(i);
		if (point > 0xffff) i++;
	}
	table.push(text.length);
	return table;
}

/**
 * The byte spans of an Astro component's TypeScript: its frontmatter's code and each
 * JavaScript script element's code, from the Astro compiler's tree.
 *
 * @param {AstroNode} node
 * @returns {Generator<Span>}
 */
function* regions(node) {
	const start = node.position?.start.offset ?? 0;
	if (node.type === "frontmatter") {
		yield [start + 3, start + 3 + Buffer.byteLength(node.value)];
		return;
	}
	if (node.type === "element" && node.name === "script") {
		const type = node.attributes.find((a) => a.name === "type")?.value ?? "";
		const code = node.children.find((c) => c.type === "text");
		if (SCRIPT_TYPES.has(type) && code?.type === "text" && code.position) {
			const from = code.position.start.offset;
			yield [from, from + Buffer.byteLength(code.value)];
		}
		return;
	}
	if ("children" in node) {
		for (const child of node.children) yield* regions(child);
	}
}

/**
 * Lex an Astro component: each TypeScript region on its own, the rest returned unread.
 *
 * @param {Source} source
 */
async function astro({ name, text }) {
	const { ast } = await parse(text, { position: true });
	const unit = fromBytes(text);
	/** @type {Span[]} */
	const comments = [];
	/** @type {Span[]} */
	const literals = [];
	/** @type {Span[]} */
	const unread = [];
	let after = 0;
	/** @param {number} byte */
	const at = (byte) => {
		const index = unit[byte];
		if (index === undefined) throw new RangeError(`${name}: no character at byte ${byte}`);
		return index;
	};
	for (const [start, end] of regions(ast)) {
		const from = at(start);
		const to = at(end);
		// The region alone, at its own offsets: every other character becomes a space.
		const alone = text.replace(/[^\n]/g, (c, i) => (i >= from && i < to ? c : " "));
		const found = script(name, alone, ts.ScriptKind.TS);
		comments.push(...found.comments);
		literals.push(...found.literals);
		unread.push([after, from]);
		after = to;
	}
	unread.push([after, text.length]);
	return { name, comments, literals, unread };
}

/**
 * @param {Source} source
 */
async function lex(source) {
	if (source.language === "astro") return astro(source);
	const kind = source.language === "javascript" ? ts.ScriptKind.JS : ts.ScriptKind.TS;
	return { name: source.name, ...script(source.name, source.text, kind), unread: [] };
}

/** @type {Buffer[]} */
const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
/** @type {Source[]} */
const sources = JSON.parse(Buffer.concat(chunks).toString("utf8"));
try {
	const out = [];
	for (const source of sources) out.push(await lex(source));
	process.stdout.write(JSON.stringify(out));
} catch (err) {
	if (!(err instanceof SyntaxError)) throw err;
	process.stderr.write(`${err.message}\n`);
	process.exitCode = 2;
} finally {
	teardown();
}
