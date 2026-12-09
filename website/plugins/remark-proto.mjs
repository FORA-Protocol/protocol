// remark-proto renders proto-derived content and links proto references in ONE
// mdast pass, so the same autolink that runs on prose also runs on the rendered
// tables:
//   ::proto-enum{name=ObligationKind numbers}  -> a value/description table from the
//                                                 descriptor (descriptions = proto comments)
//   ::proto-enum{name=ObligationKind label=Kind} -> guide-style (name + description)
//   ::proto-vocab{axis=function}               -> the registered token list for an axis
// On a proto reference page, a message, enum or service directive also renders the
// element's own leading comment above its table, and a section that restates that comment
// in prose fails the build (proto-section.mjs; a section listed in
// proto-section-prose.json renders the table alone).
// Then every `Message.field` / `Service.Method` / `ENUM_VALUE` / `Type` inline-code
// reference (in prose and in the generated cells) is resolved against the descriptor:
// resolved + documented on SOME reference/proto-*.mdx -> a link to that page's anchor; a
// high-confidence dotted ref whose proto type exists but member doesn't -> the build FAILS.
// Source of truth is the descriptor (see proto-schema.mjs); the slug is github-slugger
// (Starlight's).

/** @import {} from "mdast-util-directive" */
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import GithubSlugger from "github-slugger";
import { fromMarkdown } from "mdast-util-from-markdown";
import { gfmTableFromMarkdown } from "mdast-util-gfm-table";
import { gfmTable } from "micromark-extension-gfm-table";
import { SKIP, visit } from "unist-util-visit";
import { loadSchema } from "./proto-schema.mjs";
import {
	commentNodes,
	plainText,
	prepareSections,
	proseSections,
	REFERENCE_DIR,
	REFERENCE_FILE,
	rendersComment,
} from "./proto-section.mjs";

// Reference pages are DISCOVERED, not listed: every reference/proto-*.mdx is a proto
// package's page, and a new package's page registers itself. The descriptor already spans
// every package (proto-schema.mjs walks all of fds.file), so a hardcoded single page meant
// every symbol of a second package resolved yet silently linked nowhere.
const ignoreFile = new URL("../proto-symbols-ignore.json", import.meta.url);

const RE_MSG_FIELD = /^[A-Z][A-Za-z0-9]+\.[a-z][A-Za-z0-9_]+$/;
const RE_SVC_METHOD = /^[A-Z][A-Za-z0-9]+\.[A-Z][A-Za-z0-9]+$/;
const RE_ENUM_VALUE = /^[A-Z][A-Z0-9]+(?:_[A-Z0-9]+)+$/;
const RE_TYPE = /^[A-Z][A-Za-z0-9]+$/;

/**
 * @typedef {import("./proto-schema.mjs").Schema & {
 *   pageOf: Map<string, string>,
 *   ignore: Set<string>,
 *   enumPrefixes: string[],
 *   prose: Set<string>,
 * }} State
 */

/** @type {State | undefined} */
let state;
function setup() {
	if (state) return state;
	const schema = loadSchema();
	const { enums, symbols } = schema;
	const pageOf = discoverPages(symbols);
	const ignore = new Set(JSON.parse(readFileSync(fileURLToPath(ignoreFile), "utf8")).ignore ?? []);
	const stale = [...ignore].filter((k) => symbols[k]); // self-cleaning
	if (stale.length) {
		throw new Error(
			`proto-symbols-ignore.json: entries now resolve in the descriptor — remove: ${stale.sort().join(", ")}`,
		);
	}
	// SCREAMING_SNAKE_ prefix per enum (PricingModel -> PRICING_MODEL_). A token
	// carrying one of these prefixes is unambiguously a reference to that enum's
	// value, so it must resolve (a renamed/removed value fails the build) — unlike a
	// bare short form (PER_UNIT) or a non-proto ALL_CAPS token (RFC_9421).
	const enumPrefixes = Object.keys(enums).map((n) => `${screamingSnake(n)}_`);
	state = { ...schema, pageOf, ignore, enumPrefixes, prose: proseSections() };
	return state;
}

// A symbol is linkable iff some reference page carries a heading whose slug is the
// symbol's type name — pageOf maps that slug to the page owning it (no dead anchors, and
// no anchor on the WRONG page). Restricted to SYMBOL slugs: `## Services` is a heading on
// every proto page and is not a proto type, so it must not enter the map (nor collide).
/** @param {import("./proto-schema.mjs").Schema["symbols"]} symbols */
function discoverPages(symbols) {
	const symSlugs = new Set(Object.values(symbols).map((s) => slug(s.type)));
	/** @type {Map<string, string>} */
	const pageOf = new Map();
	for (const file of readdirSync(REFERENCE_DIR)
		.filter((n) => REFERENCE_FILE.test(n))
		.sort()) {
		const url = `/reference/${file.replace(/\.mdx$/, "")}/`; // trailing slash: starlight-links-validator
		for (const s of headingSlugs(readFileSync(new URL(file, REFERENCE_DIR), "utf8"))) {
			if (!symSlugs.has(s)) continue;
			const owner = pageOf.get(s);
			if (owner !== undefined) {
				throw new Error(
					`two proto reference pages document "${s}" (${owner} and ${url}); ` +
						`a symbol cannot have two anchors — rename one heading or split the symbol.`,
				);
			}
			pageOf.set(s, url);
		}
	}
	return pageOf;
}

// The slug of every heading outside a code fence in one page.
/** @param {string} mdx */
function headingSlugs(mdx) {
	// Per PAGE: a GithubSlugger instance dedupes across calls, so one shared instance would
	// slug a heading repeated on a later page to `services-1`. Starlight slugs within a page.
	const sl = new GithubSlugger();
	/** @type {string[]} */
	const slugs = [];
	let fence = false;
	for (const ln of mdx.split("\n")) {
		if (ln.trimStart().startsWith("```")) {
			fence = !fence;
			continue;
		}
		if (fence) continue;
		const heading = /^#{1,6}\s+(.+?)\s*$/.exec(ln)?.[1];
		if (heading !== undefined) slugs.push(sl.slug(heading));
	}
	return slugs;
}

/** @param {string} pascal */
const screamingSnake = (pascal) => pascal.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toUpperCase();
/** @param {string} s */
const slug = (s) => new GithubSlugger().slug(s);
/**
 * @param {string} value
 * @returns {import("mdast").Text}
 */
const text = (value) => ({ type: "text", value });
/**
 * @param {string} value
 * @returns {import("mdast").InlineCode}
 */
const code = (value) => ({ type: "inlineCode", value });

// Build the table by parsing a GFM markdown string — this yields exactly the mdast
// shape a hand-written table produces (which Astro renders), and lets a backticked
// symbol in a proto comment become inline code that the autolink pass then links.
/** @param {string | null | undefined} s */
const esc = (s) =>
	(s || "")
		.replace(/\|/g, "\\|")
		.replace(/\s*\n\s*/g, " ")
		.trim();

/**
 * @param {string} md
 * @returns {import("mdast").RootContent[]}
 */
const tableNodes = (md) =>
	fromMarkdown(md, { extensions: [gfmTable()], mdastExtensions: [gfmTableFromMarkdown()] }).children;

/**
 * @param {import("./proto-schema.mjs").Schema["enums"][string]} rows
 * @param {{ numbers: boolean, label: string | null | undefined, full: boolean }} options
 */
function enumTableNodes(rows, { numbers, label, full }) {
	/** @param {(typeof rows)[number]} r */
	const nameOf = (r) => (full ? r.full : r.value); // full = fully-qualified DENIAL_REASON_X
	if (numbers) {
		return tableNodes(
			`| Value | Name | Description |\n| --- | --- | --- |\n${rows
				.map((r) => `| ${r.number} | \`${nameOf(r)}\` | ${esc(r.doc)} |`)
				.join("\n")}`,
		);
	}
	// Drop only the *_UNSPECIFIED sentinel zero — an enum whose 0 is a real value
	// (PricingMetering.ONLINE, CitationFormat.LINK) keeps it.
	return tableNodes(
		`| ${label || "Value"} | Description |\n| --- | --- |\n${rows
			.filter((r) => !(r.number === 0 && /_UNSPECIFIED$/.test(r.full)))
			.map((r) => `| \`${nameOf(r)}\` | ${esc(r.doc)} |`)
			.join("\n")}`,
	);
}

// Message field table — same mdast shape a hand-written table produces, so a
// backticked symbol in a field comment still autolinks in the pass below.
/** @param {import("./proto-schema.mjs").Schema["messages"][string]} rows */
function messageTableNodes(rows) {
	return tableNodes(
		`| Field | Type | Number | Description |\n| --- | --- | --- | --- |\n${rows
			.map((r) => `| \`${r.field}\` | ${esc(r.type)} | ${r.number} | ${esc(r.doc)} |`)
			.join("\n")}`,
	);
}

// Service RPC table — request/response are backticked so they autolink to their
// message headings exactly as the hand-typed service tables did.
/** @param {import("./proto-schema.mjs").Schema["services"][string]} rows */
function serviceTableNodes(rows) {
	return tableNodes(
		`| RPC | Request | Response | Description |\n| --- | --- | --- | --- |\n${rows
			.map((r) => `| \`${r.rpc}\` | \`${r.request}\` | \`${r.response}\` | ${esc(r.doc)} |`)
			.join("\n")}`,
	);
}

/**
 * @param {string[]} tokens
 * @param {import("./proto-schema.mjs").Schema["vocabAliases"][string]} [aliases]
 * @returns {import("mdast").Paragraph}
 */
function vocabParagraph(tokens, aliases = []) {
	if (!tokens.length)
		return { type: "paragraph", children: [{ type: "emphasis", children: [text("(no registered tokens)")] }] };
	/** @type {import("mdast").PhrasingContent[]} */
	const kids = [];
	tokens.forEach((t, i) => {
		if (i) kids.push(text(" "));
		kids.push(code(t));
	});
	if (aliases.length) {
		// The accepted spellings an Exchange canonicalises at ingest, rendered from the
		// same descriptor option that generates the Aliases / canonical faces.
		kids.push({ type: "break" });
		kids.push({ type: "emphasis", children: [text("Accepted aliases, canonicalised at ingest: ")] });
		aliases.forEach((a, i) => {
			if (i) kids.push(text(", "));
			kids.push(code(a.alias), text(" → "), code(a.canonical));
		});
	}
	return { type: "paragraph", children: kids };
}

/**
 * The nodes a proto directive stands for, or null when `node` is not one. Throws when
 * the directive names something the descriptor does not have.
 * @param {import("mdast-util-directive").Directives} node
 * @param {State} schema
 * @param {string} where
 * @param {Set<import("mdast").Nodes>} tableOnly the directives that render their table alone
 * @returns {import("mdast").RootContent[] | null}
 */
function expandDirective(node, schema, where, tableOnly) {
	const name = node.attributes?.name || plainText(node);
	const nodes = directiveTable(node, name, schema, where);
	if (!nodes || !rendersComment(node, where, tableOnly)) return nodes;
	return [...commentNodes(schema.docs[name] ?? ""), ...nodes];
}

/**
 * The table or token list a proto directive stands for, or null when `node` is not one.
 * @param {import("mdast-util-directive").Directives} node
 * @param {string} name the element the directive names
 * @param {State} schema
 * @param {string} where
 * @returns {import("mdast").RootContent[] | null}
 */
function directiveTable(node, name, schema, where) {
	const attrs = node.attributes ?? {};
	switch (node.name) {
		case "proto-enum": {
			const rows = schema.enums[name];
			if (!rows) throw new Error(`${where}: proto-enum references unknown enum "${name}"`);
			return enumTableNodes(rows, { numbers: "numbers" in attrs, label: attrs.label, full: "full" in attrs });
		}
		case "proto-message": {
			const rows = schema.messages[name];
			if (!rows) throw new Error(`${where}: proto-message references unknown message "${name}"`);
			return messageTableNodes(rows);
		}
		case "proto-service": {
			const rows = schema.services[name];
			if (!rows) throw new Error(`${where}: proto-service references unknown service "${name}"`);
			return serviceTableNodes(rows);
		}
		case "proto-vocab": {
			const axis = attrs.axis || plainText(node);
			const tokens = schema.vocab[axis];
			if (!tokens) throw new Error(`${where}: proto-vocab references unknown axis "${axis}"`);
			return [vocabParagraph(tokens, schema.vocabAliases[axis] ?? [])];
		}
		default:
			return null;
	}
}

// Whether an inline-code token is a proto reference that must resolve ("hard") or one
// that is linked only when it does ("soft"), and whether it is an enum value carrying a
// known enum prefix.
/**
 * @param {string} t
 * @param {string[]} enumPrefixes
 */
function classify(t, enumPrefixes) {
	// A token carrying a known enum prefix is unambiguously an enum-value
	// reference — resolve-or-fail, so a renamed value fails anywhere (manual
	// tables included). Bare short forms / unknown prefixes stay best-effort.
	const prefixedEnumValue = RE_ENUM_VALUE.test(t) && enumPrefixes.some((p) => t.startsWith(p));
	const hard = RE_MSG_FIELD.test(t) || RE_SVC_METHOD.test(t) || prefixedEnumValue;
	const soft = RE_ENUM_VALUE.test(t) || RE_TYPE.test(t);
	return { prefixedEnumValue, hard, soft };
}

// Whether an unresolved hard reference is drift: a known-enum-prefixed value that
// resolves to nothing is renamed/removed; Message.field / Service.Method is drift only
// when the type before the dot is a known proto symbol but the member is gone.
/**
 * @param {string} t
 * @param {boolean} prefixedEnumValue
 * @param {State["symbols"]} symbols
 */
function isDrift(t, prefixedEnumValue, symbols) {
	if (prefixedEnumValue) return true;
	const owner = symbols[t.slice(0, t.indexOf("."))];
	return owner !== undefined && (owner.kind === "message" || owner.kind === "service" || owner.kind === "enum");
}

/**
 * Link every proto reference in the tree to its reference page and return the ones that
 * resolve to nothing although they should.
 * @param {import("mdast").Root} tree
 * @param {State} schema
 */
function autolink(tree, { symbols, pageOf, ignore, enumPrefixes }) {
	/** @type {Set<string>} */
	const unresolved = new Set();
	visit(tree, "inlineCode", (node, index, parent) => {
		if (!parent || index == null || parent.type === "link") return;
		const t = node.value;
		const { prefixedEnumValue, hard, soft } = classify(t, enumPrefixes);
		if (!hard && !soft) return;
		const sym = symbols[t];
		if (!sym) {
			if (hard && !ignore.has(t) && isDrift(t, prefixedEnumValue, symbols)) unresolved.add(t);
			return;
		}
		const s = slug(sym.type);
		const page = pageOf.get(s);
		if (!page) return; // resolved but undocumented on any reference page → not linked
		parent.children[index] = { type: "link", url: `${page}#${s}`, children: [node] };
		return [SKIP, index + 1];
	});
	return unresolved;
}

export default function remarkProto() {
	/**
	 * @param {import("mdast").Root} tree
	 * @param {import("vfile").VFile} file
	 */
	return (tree, file) => {
		const schema = setup();
		const where = file?.path ?? "doc";

		// 0. a reference-page section shows the proto comment, not a hand copy of it
		const tableOnly = prepareSections(tree, where, schema.prose);

		// 1. expand directives into tables / token lists
		visit(tree, (node, index, parent) => {
			if (node.type !== "leafDirective" && node.type !== "containerDirective" && node.type !== "textDirective") return;
			if (!parent || index == null) return;
			const nodes = expandDirective(node, schema, where, tableOnly);
			if (!nodes) return;
			parent.children.splice(index, 1, ...nodes);
			return [SKIP, index + nodes.length];
		});

		// 2. autolink proto references across prose AND the generated cells
		const unresolved = autolink(tree, schema);
		if (unresolved.size) {
			throw new Error(
				`${where}: unknown proto reference(s) — ${[...unresolved].sort().join(", ")}. ` +
					`Fix the symbol name, or if it names a removed/renamed type, add it to website/proto-symbols-ignore.json.`,
			);
		}
	};
}
