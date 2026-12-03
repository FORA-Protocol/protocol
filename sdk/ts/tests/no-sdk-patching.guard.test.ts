// Structural guard: no test of the TypeScript SDK replaces or overwrites the SDK's own modules.
//
// The rule and its reason are AGENTS.md's, under "SDK code": no test overwrites the SDK's own
// module-level state. The Go and Python SDKs hold it with their own parsers
// (sdk/go/internal/patchguard and sdk/python/tests/test_guards_no_sdk_patching.py). Every test
// file is read except a path the exemption table names with its reason, and an exemption that
// matches no file fails the guard.
//
// In TypeScript the test files are every file under sdk/ts/tests, the harness modules
// included, with a TypeScript or JavaScript extension, read with the TypeScript compiler
// API. An SDK source path is a module specifier that names the package itself
// (@fora-protocol/sdk-l1) or that, resolved the way Vite resolves it (a relative specifier
// from the file, a root-relative one from sdk/ts, an absolute one as written), lands in
// sdk/ts or gen/ts outside a tests or node_modules directory. A finding is a call of `mock` or `doMock`, on any
// receiver, whose first argument is an SDK source path or an `import()` of one; a call of
// `spyOn`, on any receiver, whose first argument is reached from an SDK module; an
// assignment, a compound assignment, `++`, `--` or `delete` whose target is a member of
// one; and `Object.defineProperty`, `Object.defineProperties`, `Object.assign`,
// `Reflect.set`, `Reflect.defineProperty` or `Reflect.deleteProperty` on one. A value is
// reached from an SDK module when it is a name an import of an SDK source path binds, a
// name a variable declaration binds to an `import()` of one, that `import()` itself, or a
// member of any of these. Mocking a third-party or node: module, and spying on anything
// else, is not a finding; a mutation through a method (`.set`, `.push`), a value a harness
// module re-exports, a specifier assembled at run time and an alias the Vitest config
// defines (`resolve.alias`) are not caught.

import { existsSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { type Exemption, scan } from "./harness/paths.ts";

const sdkRoot = fileURLToPath(new URL("../", import.meta.url));
const testsRoot = join(sdkRoot, "tests");
const SOURCE_ROOTS = [sdkRoot, resolve(sdkRoot, "../../gen/ts")];
const PACKAGE = "@fora-protocol/sdk-l1";
const MOCKS: ReadonlySet<string> = new Set(["mock", "doMock"]);
const SETTERS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
	["Object", new Set(["defineProperty", "defineProperties", "assign"])],
	["Reflect", new Set(["set", "defineProperty", "deleteProperty"])],
]);
const WRITES: ReadonlySet<ts.SyntaxKind> = new Set([
	ts.SyntaxKind.EqualsToken,
	...Array.from(
		{ length: ts.SyntaxKind.LastCompoundAssignment - ts.SyntaxKind.FirstCompoundAssignment + 1 },
		(_, i) => ts.SyntaxKind.FirstCompoundAssignment + i,
	),
]);

/** The guard's config: each path under sdk/ts/tests it does not read, as a regular
 * expression over the slash-separated relative path, and the reason. Nothing is exempt. */
const EXEMPTIONS: readonly Exemption[] = [];

/** The suffixes Vite tries on a path, in its order, before it gives up on it: none, then
 * each extension it resolves. */
const RESOLVED_SUFFIXES = ["", ".mjs", ".js", ".mts", ".ts", ".jsx", ".tsx", ".json"];

/** Where `specifier`, written in the file at `fileName`, lands on disk, the way Vite resolves
 * an import or a `vi.mock` path: a relative specifier from the file's directory; a
 * root-relative one ("/resolvers/ssrf.ts") from the project root, sdk/ts, when a file or
 * directory is there, and otherwise as an absolute path; an absolute path as written. A
 * bare specifier lands nowhere. */
function landsAt(specifier: string, fileName: string): string | undefined {
	if (specifier.startsWith(".")) return resolve(dirname(fileName), specifier);
	if (specifier.startsWith("/")) {
		const fromRoot = join(sdkRoot, specifier);
		return RESOLVED_SUFFIXES.some((suffix) => existsSync(fromRoot + suffix)) ? fromRoot : specifier;
	}
	return isAbsolute(specifier) ? specifier : undefined;
}

/** Whether `specifier`, written in the file at `fileName`, names an SDK source path. */
function sdkPath(specifier: string, fileName: string): boolean {
	if (specifier === PACKAGE || specifier.startsWith(`${PACKAGE}/`)) return true;
	const target = landsAt(specifier, fileName);
	if (target === undefined) return false;
	return SOURCE_ROOTS.some((root) => {
		const rel = relative(root, target).split("\\").join("/");
		return rel !== "" && !rel.startsWith("..") && !/(?:^|\/)(?:tests|node_modules)(?:\/|$)/.test(rel);
	});
}

/** The text of a string literal or plain template literal, or undefined. */
function literal(node: ts.Node | undefined): string | undefined {
	return node !== undefined && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))
		? node.text
		: undefined;
}

/** `node` without the parentheses, type assertions, non-null assertions and `await` around it. */
function unwrap(node: ts.Expression): ts.Expression {
	let inner = node;
	while (
		ts.isParenthesizedExpression(inner) ||
		ts.isAsExpression(inner) ||
		ts.isNonNullExpression(inner) ||
		ts.isSatisfiesExpression(inner) ||
		ts.isTypeAssertionExpression(inner) ||
		ts.isAwaitExpression(inner)
	) {
		inner = inner.expression;
	}
	return inner;
}

/** The findings of one parsed file, by the forms the rule counts. */
class Finder {
	readonly found: string[] = [];
	private readonly bound = new Set<string>();

	constructor(
		private readonly file: ts.SourceFile,
		private readonly fileName: string,
	) {
		this.bind(file);
		this.visit(file);
	}

	/** Whether `node` is an `import()` of an SDK source path. */
	private importsSdk(node: ts.Node): boolean {
		if (!ts.isCallExpression(node) || node.expression.kind !== ts.SyntaxKind.ImportKeyword) return false;
		const specifier = literal(node.arguments[0]);
		return specifier !== undefined && sdkPath(specifier, this.fileName);
	}

	/** Records every name an import of an SDK source path binds in `node`, and every name a
	 * variable declaration binds to a value reached from an SDK module. */
	private bind(node: ts.Node): void {
		if (ts.isImportDeclaration(node)) this.bindImport(node);
		if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
			if (this.reachesSdk(node.initializer)) this.bound.add(node.name.text);
		}
		ts.forEachChild(node, (child) => this.bind(child));
	}

	/** Records the names `node` binds, if it imports an SDK source path. */
	private bindImport(node: ts.ImportDeclaration): void {
		const specifier = literal(node.moduleSpecifier);
		const clause = node.importClause;
		if (specifier === undefined || !sdkPath(specifier, this.fileName) || clause === undefined) return;
		const named = clause.namedBindings;
		const names = [
			clause.name,
			named && ts.isNamespaceImport(named) ? named.name : undefined,
			...(named && ts.isNamedImports(named) ? named.elements.map((e) => e.name) : []),
		];
		for (const name of names) if (name !== undefined) this.bound.add(name.text);
	}

	/** Whether `node` is reached from an SDK module. */
	private reachesSdk(node: ts.Expression): boolean {
		const inner = unwrap(node);
		if (ts.isIdentifier(inner)) return this.bound.has(inner.text);
		if (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) {
			return this.reachesSdk(inner.expression);
		}
		return this.importsSdk(inner);
	}

	/** Whether writing to `target` overwrites a member of an SDK module. */
	private overwrites(target: ts.Expression): boolean {
		const inner = unwrap(target);
		return (
			(ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) && this.reachesSdk(inner.expression)
		);
	}

	/** Whether `call` mocks an SDK module, or spies on or sets a member of one. */
	private patches(call: ts.CallExpression): boolean {
		const callee = unwrap(call.expression);
		const name = ts.isPropertyAccessExpression(callee) ? callee.name.text : ts.isIdentifier(callee) ? callee.text : "";
		const [first] = call.arguments;
		if (first === undefined) return false;
		if (MOCKS.has(name)) {
			const specifier = literal(first);
			return specifier !== undefined ? sdkPath(specifier, this.fileName) : this.importsSdk(first);
		}
		const receiver = ts.isPropertyAccessExpression(callee) ? unwrap(callee.expression) : undefined;
		const setter = receiver !== undefined && ts.isIdentifier(receiver) && SETTERS.get(receiver.text)?.has(name);
		return (name === "spyOn" || setter === true) && this.reachesSdk(first);
	}

	/** Whether `node` writes to, mocks, spies on or sets SDK module state. */
	private isFinding(node: ts.Node): boolean {
		if (ts.isBinaryExpression(node) && WRITES.has(node.operatorToken.kind)) return this.overwrites(node.left);
		if (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) {
			const update = node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken;
			return update && this.overwrites(node.operand);
		}
		if (ts.isDeleteExpression(node)) return this.overwrites(node.expression);
		return ts.isCallExpression(node) && this.patches(node);
	}

	private visit(node: ts.Node): void {
		if (this.isFinding(node)) {
			const { line, character } = this.file.getLineAndCharacterOfPosition(node.getStart(this.file));
			this.found.push(`${line + 1}:${character + 1} ${node.getText(this.file)}`);
		}
		ts.forEachChild(node, (child) => this.visit(child));
	}
}

/** Each place `source` mocks, spies on or overwrites SDK module state, as "line:column
 * code". `fileName` is where the file sits: relative specifiers resolve from it. */
function sdkPatches(source: string, fileName = join(testsRoot, "planted.test.ts")): string[] {
	const file = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true);
	return new Finder(file, fileName).found;
}

describe("no SDK test replaces or overwrites the SDK's own modules", () => {
	it("holds for every test file outside the exemptions", () => {
		const { offenders, unused, files } = scan(testsRoot, EXEMPTIONS, sdkPatches);
		expect(files).toBeGreaterThan(0);
		expect(offenders, "pass what the test needs through the public API instead").toEqual([]);
		expect(unused, "an exemption matches no file; remove it").toEqual([]);
	});
});

const http = 'import * as http from "../resolvers/http.ts";\n';
const ssrf = 'import { blockedAddress, LIMITS } from "../resolvers/ssrf.ts";\n';

const absoluteSsrf = join(sdkRoot, "resolvers", "ssrf.ts");

/** Every form the guard claims to catch, with each finding the source holds, as
 * "line:column code". */
const CAUGHT: ReadonlyArray<readonly [string, readonly string[]]> = [
	['vi.mock("../resolvers/ssrf.ts");', ['1:1 vi.mock("../resolvers/ssrf.ts")']],
	[
		'vi.mock("../resolvers/ssrf.ts", async (orig) => ({ ...(await orig()) }));',
		['1:1 vi.mock("../resolvers/ssrf.ts", async (orig) => ({ ...(await orig()) }))'],
	],
	['vi.doMock("../client/index.ts");', ['1:1 vi.doMock("../client/index.ts")']],
	["vi.mock(`../resolvers/ssrf.ts`);", ["1:1 vi.mock(`../resolvers/ssrf.ts`)"]],
	['vi.mock(import("../resolvers/ssrf.ts"));', ['1:1 vi.mock(import("../resolvers/ssrf.ts"))']],
	[
		'vi.mock("../src/verify.ts"); vi.mock("../core/sign.ts"); vi.mock("../index.ts");',
		['1:1 vi.mock("../src/verify.ts")', '1:30 vi.mock("../core/sign.ts")', '1:58 vi.mock("../index.ts")'],
	],
	['vi.mock("../../../gen/ts/fora/v1/fora_pb.ts");', ['1:1 vi.mock("../../../gen/ts/fora/v1/fora_pb.ts")']],
	['vi.mock("@fora-protocol/sdk-l1/verify");', ['1:1 vi.mock("@fora-protocol/sdk-l1/verify")']],
	['import { vi as v } from "vitest";\nv.mock("../resolvers/ssrf.ts");', ['2:1 v.mock("../resolvers/ssrf.ts")']],
	[
		'vi.mock("/resolvers/ssrf.ts"); vi.doMock("/resolvers/ssrf"); vi.mock("/client/index.ts");',
		['1:1 vi.mock("/resolvers/ssrf.ts")', '1:32 vi.doMock("/resolvers/ssrf")', '1:62 vi.mock("/client/index.ts")'],
	],
	[`vi.mock(${JSON.stringify(absoluteSsrf)});`, [`1:1 vi.mock(${JSON.stringify(absoluteSsrf)})`]],
	['import * as s from "/resolvers/ssrf.ts";\ns.LIMITS.max = 0;', ["2:1 s.LIMITS.max = 0"]],
	[`${http}vi.spyOn(http, "createGuardedFetch");`, ['2:1 vi.spyOn(http, "createGuardedFetch")']],
	[`${ssrf}vi.spyOn(LIMITS, "max");`, ['2:1 vi.spyOn(LIMITS, "max")']],
	[`${http}vi.spyOn(http.inner as any, "x");`, ['2:1 vi.spyOn(http.inner as any, "x")']],
	[
		'const m = await import("../resolvers/ssrf.ts");\nvi.spyOn(m, "blockedAddress");',
		['2:1 vi.spyOn(m, "blockedAddress")'],
	],
	[
		'vi.spyOn(await import("../resolvers/ssrf.ts"), "blockedAddress");',
		['1:1 vi.spyOn(await import("../resolvers/ssrf.ts"), "blockedAddress")'],
	],
	[
		`${ssrf}LIMITS.max = 0; LIMITS["min"] = 0; (LIMITS as any).x = 1;`,
		["2:1 LIMITS.max = 0", '2:17 LIMITS["min"] = 0', "2:36 (LIMITS as any).x = 1"],
	],
	[
		`${ssrf}LIMITS.max += 1; LIMITS.max++; --LIMITS.max; LIMITS.max ??= 1;`,
		["2:1 LIMITS.max += 1", "2:18 LIMITS.max++", "2:32 --LIMITS.max", "2:46 LIMITS.max ??= 1"],
	],
	[`${ssrf}delete (LIMITS as any).max;`, ["2:1 delete (LIMITS as any).max"]],
	[
		`${http}Object.defineProperty(http, "x", { value: 1 }); Object.assign(http, {});`,
		['2:1 Object.defineProperty(http, "x", { value: 1 })', "2:49 Object.assign(http, {})"],
	],
	[
		`${http}Reflect.set(http, "x", 1); Reflect.deleteProperty(http, "x");`,
		['2:1 Reflect.set(http, "x", 1)', '2:28 Reflect.deleteProperty(http, "x")'],
	],
	[
		`${http}Object.defineProperties(http, {}); Reflect.defineProperty(http, "x", {});`,
		["2:1 Object.defineProperties(http, {})", '2:36 Reflect.defineProperty(http, "x", {})'],
	],
];

/** Forms the guard must not count: mentions, other modules, reads and local copies. */
const NOT_COUNTED: readonly string[] = [
	'// vi.mock("../resolvers/ssrf.ts") is named here and not run\nconst x = 1;',
	'const s = "vi.mock(\\"../resolvers/ssrf.ts\\")";',
	'vi.mock("undici"); vi.mock("node:dns/promises"); vi.mock("./peernet.ts");',
	'vi.spyOn(console, "warn"); vi.spyOn(tls, "connect");',
	`${ssrf}const x = LIMITS.max; const y = blockedAddress("10.0.0.1");`,
	`${ssrf}const local = { ...LIMITS }; local.max = 0;`,
	`${ssrf}const m = new Map(); m.set(LIMITS, 1); Object.assign({}, LIMITS);`,
	'vi.mock("../resolvers/" + "ssrf.ts");',
	'vi.mock("/tests/peernet.ts"); vi.mock("/no/such/place.ts"); vi.mock("/node_modules/undici/index.js");',
];

describe("the SDK-patching guard is seen to fail", () => {
	it.each(CAUGHT)("catches %s", (source, found) => {
		expect(sdkPatches(source)).toEqual(found);
	});

	it.each(NOT_COUNTED)("does not count %s", (source) => {
		expect(sdkPatches(source)).toEqual([]);
	});

	it("names an SDK source path by where it resolves", () => {
		const from = join(testsRoot, "a.test.ts");
		expect(sdkPath("../resolvers/http.ts", from)).toBe(true);
		expect(sdkPath("./peernet.ts", from)).toBe(false);
		expect(sdkPath("../node_modules/undici/index.js", from)).toBe(false);
		expect(sdkPath("../../../website/x.ts", from)).toBe(false);
		expect(sdkPath("@fora-protocol/sdk-l1", from)).toBe(true);
		expect(sdkPath("@fora-protocol/sdk-l1-other", from)).toBe(false);
		expect(sdkPath("/resolvers/http.ts", from)).toBe(true);
		expect(sdkPath(join(sdkRoot, "resolvers/http.ts"), from)).toBe(true);
		expect(sdkPath("/tests/peernet.ts", from)).toBe(false);
		expect(sdkPath("/no/such/place.ts", from)).toBe(false);
	});
});
