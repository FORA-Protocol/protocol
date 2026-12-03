// Structural guard: the TypeScript SDK's library code reads no environment variable.
//
// The rule and its reason are AGENTS.md's, under "SDK code": the SDK's library code names no
// environment reader. The Go and Python SDKs hold it with their own parsers
// (sdk/go/internal/envguard and sdk/python/tests/test_guards_no_environment_reads.py).
// Every source file under the SDK's root is read except a path the exemption table names
// with its reason, and an exemption that matches no file fails the guard.
//
// In TypeScript the SDK's root is sdk/ts, every file with a TypeScript or JavaScript
// extension (.ts, .tsx, .mts, .cts, .js, .jsx, .mjs, .cjs) is read with the TypeScript
// compiler API, and the set (READERS) is the member that holds the environment on
// `process`, `Deno`, `Bun` and `import.meta`, and the node:os functions that read HOME
// or TMPDIR. A name counts as any identifier (a member name, a binding, an import or
// export specifier, a property or parameter name) and any string literal or plain
// template literal.

import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { type Exemption, exemptionOf, SOURCE, scan, sourcesUnder } from "./harness/paths.ts";

const root = fileURLToPath(new URL("../", import.meta.url));
const READERS: ReadonlySet<string> = new Set(["env", "homedir", "tmpdir"]);

/** The guard's config: each path under the SDK's root it does not read, as a regular
 * expression over the slash-separated relative path, and the reason. */
const EXEMPTIONS: readonly Exemption[] = [
	{
		pattern: /^tests\//,
		reason: "the suite applies the SDK, and stubs the retired variables on purpose to prove nothing reads them",
	},
	{ pattern: /(?:^|\/)node_modules\//, reason: "installed third-party packages, not this SDK's code" },
];

/** The name `node` writes in code, if the rule counts its form. */
function nameOf(node: ts.Node): string | undefined {
	if (ts.isIdentifier(node)) return node.text;
	if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
	return undefined;
}

/** Each environment reader `source` names, as "line:column name". `fileName` picks the
 * parser's dialect from its extension. */
function environmentReaders(source: string, fileName = "guarded.ts"): string[] {
	const file = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true);
	const found: string[] = [];
	const visit = (node: ts.Node): void => {
		const name = nameOf(node);
		if (name !== undefined && READERS.has(name)) {
			const { line, character } = file.getLineAndCharacterOfPosition(node.getStart(file));
			found.push(`${line + 1}:${character + 1} ${name}`);
		}
		ts.forEachChild(node, visit);
	};
	visit(file);
	return found;
}

describe("no SDK library file reads the environment", () => {
	it("holds for every source file outside the exemptions", () => {
		const { offenders, unused, files } = scan(root, EXEMPTIONS, environmentReaders);
		// The positive control of the walk: it reaches the files a level down, under src/.
		expect(files, "the walk did not reach the files under src/").toBeGreaterThanOrEqual(sourcesUnder("src").length);
		expect(offenders, "pass the value in through the API instead").toEqual([]);
		expect(unused, "an exemption matches no file; remove it").toEqual([]);
	});

	it("reads every TypeScript and JavaScript extension", () => {
		for (const ext of ["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"]) {
			expect(SOURCE.test(`file.${ext}`), ext).toBe(true);
			expect(environmentReaders("const x = process.env;", `file.${ext}`), ext).toEqual(["1:19 env"]);
		}
		expect(SOURCE.test("file.json")).toBe(false);
	});

	it.each([
		["const x = process.env.X;", ["1:19 env"]],
		['const x = process["env"];', ["1:19 env"]],
		["const x = globalThis.process.env;", ["1:30 env"]],
		['const x = globalThis["process"].env;', ["1:33 env"]],
		["const p = process; const x = p.env;", ["1:32 env"]],
		["const x = (process as any).env;", ["1:28 env"]],
		['const x = Reflect.get(process, "env");', ["1:32 env"]],
		["const x = Deno.env.get('X');", ["1:16 env"]],
		["const x = Bun.env.X;", ["1:15 env"]],
		["const x = import.meta.env.X;", ["1:23 env"]],
		["const { env } = process;", ["1:9 env"]],
		["const { env: e } = globalThis.process;", ["1:9 env"]],
		['import { env } from "node:process";', ["1:10 env"]],
		['import { env as e } from "process";', ["1:10 env"]],
		['const { env } = await import("node:process");', ["1:9 env"]],
		['const x = (await import("node:process")).default.env;', ["1:50 env"]],
		['const x = require("process").env;', ["1:30 env"]],
		["const key = `env`; const x = process[key];", ["1:13 env"]],
		['import { homedir, tmpdir } from "node:os";', ["1:10 homedir", "1:19 tmpdir"]],
		["const x = os.homedir() + os.tmpdir();", ["1:14 homedir", "1:29 tmpdir"]],
		["const config = { env: 1 };", ["1:18 env"]],
		['const s = "a // b # c"; const x = process.env.X;', ["1:43 env"]],
	])("catches %s", (source, found) => {
		expect(environmentReaders(source)).toEqual(found);
	});

	it.each([
		"// process.env is not read\nconst x = 1;",
		"/* Deno.env */ const x = 1;",
		'const s = "process.env";',
		"const processEnv = 1; const x = processEnv;",
		'import { argv } from "node:process";',
		'const x = process["e" + "nv"];',
	])("does not count %s", (source) => {
		expect(environmentReaders(source)).toEqual([]);
	});

	it("covers exactly the exempted paths", () => {
		expect(exemptionOf(EXEMPTIONS, "tests/client.test.ts")).toBeDefined();
		expect(exemptionOf(EXEMPTIONS, "node_modules/undici/index.js")).toBeDefined();
		expect(exemptionOf(EXEMPTIONS, "resolvers/http.ts")).toBeUndefined();
		expect(exemptionOf(EXEMPTIONS, "resolvers/tests.ts")).toBeUndefined();
	});
});
