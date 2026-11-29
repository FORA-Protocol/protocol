// Run API Extractor over the entry points it is given, and print one JSON line per entry
// point: its export subpath, its source file, its report's path relative to sdk/ts/api,
// the report API Extractor generated, the warnings and errors it reported, and its
// forgotten exports. scripts/gates/api_diff.py runs it and chooses the entry points.
//
// Each entry point's declarations are read from DTS, which mirrors the repository's
// layout (tsc writes them there). One TypeScript program is built for all of them and
// shared, so the declarations are parsed once. It is analyzed with the SDK's own
// sdk/ts/tsconfig.json, and its imports of packages resolve against sdk/ts/node_modules.
// The report of `./core/sign` is `core/sign.api.md`.
//
// check  compares each generated report with the committed one under sdk/ts/api, and
//        reports each that is missing or differs (API Extractor's own check,
//        console-api-report-not-copied).
// write  writes each generated report into sdk/ts/api.
//
// API Extractor's analysis messages and its documentation messages are all turned off;
// only the compiler's messages and the report check are reported. A forgotten export is
// a declaration that an entry point's API names, directly or through another forgotten
// one, and that no entry point exports, so no report holds its members. The driver
// finds them in API Extractor's own TypeScript program: from each entry point's exports
// it follows every type reference, heritage clause and `typeof` query to the
// declaration the type checker resolves it to, and on from each forgotten one. Unlike
// API Extractor's ae-forgotten-export, a declaration that another entry point exports
// is not forgotten.
//
// Usage:  node scripts/gates/api-extractor.mjs check|write DTS ENTRIES
//         ENTRIES is a JSON list of {"subpath": "./core", "source": "sdk/ts/core/verifier.ts"}.

import { mkdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CompilerState, Extractor, ExtractorConfig, ExtractorLogLevel } from "@microsoft/api-extractor";

// The TypeScript API Extractor builds its program with, so its symbols are this module's.
/** @type {typeof import("typescript")} */
const ts = createRequire(import.meta.resolve("@microsoft/api-extractor"))("typescript");

const tree = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const modules = join(tree, "sdk/ts/node_modules");
const reports = join(tree, "sdk/ts/api");

/** @param {string} entry */
const compilerOptions = (entry) => ({
	extends: join(tree, "sdk/ts/tsconfig.json"),
	compilerOptions: {
		noEmit: true,
		allowJs: false,
		checkJs: false,
		types: ["node"],
		typeRoots: [join(modules, "@types")],
		paths: { "*": [join(modules, "*")] },
	},
	include: [],
	files: [entry],
});

const silent = { default: { logLevel: ExtractorLogLevel.None, addToApiReportFile: false } };

/**
 * One entry point's API Extractor configuration. In write mode its report folder is
 * created; a check never writes into the report folder.
 *
 * @param {{ mode: string, dts: string, temp: string }} dirs
 * @param {{ subpath: string, source: string }} entry
 */
function configure(dirs, { subpath, source }) {
	const report = `${subpath.slice(2)}.api.md`;
	const dts = join(dirs.dts, source.replace(/\.ts$/, ".d.ts"));
	const folder = dirname(join(reports, report));
	if (dirs.mode === "write") mkdirSync(folder, { recursive: true });
	const config = ExtractorConfig.prepare({
		configObject: {
			projectFolder: dirs.dts,
			newlineKind: "lf",
			mainEntryPointFilePath: dts,
			compiler: { overrideTsconfig: compilerOptions(dts) },
			apiReport: {
				enabled: true,
				reportFileName: report.split("/").pop() ?? report,
				reportFolder: folder,
				reportTempFolder: dirname(join(dirs.temp, report)),
			},
			docModel: { enabled: false },
			dtsRollup: { enabled: false },
			tsdocMetadata: { enabled: false },
			messages: {
				extractorMessageReporting: silent,
				tsdocMessageReporting: silent,
				compilerMessageReporting: { default: { logLevel: ExtractorLogLevel.Warning } },
			},
		},
		configObjectFullPath: join(dirs.dts, "api-extractor.json"),
		packageJsonFullPath: join(tree, "sdk/ts/package.json"),
	});
	return { subpath, source, report, config };
}

/**
 * The declarations each entry point's API names, transitively, that no entry point
 * exports: the forgotten exports, each with its name and its declaration's source file.
 * A declaration outside the emitted declarations (a package's, or the standard
 * library's) is not one, and neither is a type parameter.
 *
 * @param {import("typescript").Program} program API Extractor's program
 * @param {string} dts the folder of the emitted declarations
 * @param {string[]} files each entry point's declaration file
 */
function forgottenExports(program, dts, files) {
	const checker = program.getTypeChecker();
	/** @param {import("typescript").Symbol} s */
	const resolved = (s) => (s.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(s) : s);
	const exportsOf = files.map((file) => {
		const source = program.getSourceFile(file);
		const module = source && checker.getSymbolAtLocation(source);
		return module ? checker.getExportsOfModule(module).map(resolved) : [];
	});
	const exported = new Set(exportsOf.flat());
	return exportsOf.map((roots) => {
		/** @type {Map<import("typescript").Symbol, { name: string, source: string }>} */
		const forgotten = new Map();
		const seen = new Set(roots);
		const pending = [...roots];
		for (let symbol = pending.pop(); symbol; symbol = pending.pop()) {
			for (const named of namedBy(symbol, checker).map(resolved)) {
				const file = named.declarations?.[0]?.getSourceFile().fileName ?? "";
				if (seen.has(named) || !file.startsWith(`${dts}/`) || named.flags & ts.SymbolFlags.TypeParameter) continue;
				seen.add(named);
				if (exported.has(named)) continue;
				pending.push(named);
				forgotten.set(named, { name: named.name, source: file.slice(dts.length + 1).replace(/\.d\.ts$/, ".ts") });
			}
		}
		return [...forgotten.values()];
	});
}

/**
 * The symbols the declarations of `symbol` name in a type position: a type reference, a
 * heritage clause and a `typeof` query.
 *
 * @param {import("typescript").Symbol} symbol
 * @param {import("typescript").TypeChecker} checker
 */
function namedBy(symbol, checker) {
	/** @type {import("typescript").Symbol[]} */
	const found = [];
	/** @param {import("typescript").Node | undefined} name */
	const add = (name) => {
		const target = name && checker.getSymbolAtLocation(ts.isQualifiedName(name) ? name.right : name);
		if (target) found.push(target);
	};
	/** @param {import("typescript").Node} node */
	const visit = (node) => {
		if (ts.isTypeReferenceNode(node)) add(node.typeName);
		else if (ts.isExpressionWithTypeArguments(node)) add(node.expression);
		else if (ts.isTypeQueryNode(node)) add(node.exprName);
		ts.forEachChild(node, visit);
	};
	for (const declaration of symbol.declarations ?? []) visit(declaration);
	return found;
}

/**
 * Run each entry point and print its JSON line.
 *
 * @param {{ mode: string, dts: string, temp: string }} dirs
 * @param {{ subpath: string, source: string }[]} given
 */
function main(dirs, given) {
	// A message names files by absolute path, under temporary directories; the tree's
	// and the declarations' prefixes are dropped, so a message reads the same every run.
	/** @param {string} text */
	const relative = (text) => text.replaceAll(`${dirs.dts}/`, "").replaceAll(`${tree}/`, "");
	const entries = given.map((entry) => configure(dirs, entry));
	const first = entries[0];
	if (first === undefined) throw new Error("no entry point was given");
	const compilerState = CompilerState.create(first.config, {
		additionalEntryPoints: entries.map((e) => e.config.mainEntryPointFilePath),
	});
	const program = /** @type {import("typescript").Program} */ (compilerState.program);
	const files = entries.map((e) => e.config.mainEntryPointFilePath);
	const forgotten = forgottenExports(program, dirs.dts, files);
	entries.forEach(({ subpath, source, report, config }, i) => {
		/** @type {{ id: string, level: string, category: string, text: string }[]} */
		const messages = [];
		Extractor.invoke(config, {
			compilerState,
			localBuild: dirs.mode === "write",
			messageCallback: (m) => {
				m.handled = true;
				if (m.logLevel === ExtractorLogLevel.Warning || m.logLevel === ExtractorLogLevel.Error)
					messages.push({ id: m.messageId, level: m.logLevel, category: m.category, text: relative(m.text) });
			},
		});
		const text = readFileSync(join(dirs.temp, report), "utf8");
		const row = { entry: subpath, source, report, text, messages, forgotten: forgotten[i] };
		process.stdout.write(`${JSON.stringify(row)}\n`);
	});
}

const [mode, dts, entries] = process.argv.slice(2);
if ((mode !== "check" && mode !== "write") || !dts || !entries) {
	process.stderr.write("usage: node scripts/gates/api-extractor.mjs check|write DTS ENTRIES\n");
	process.exit(2);
}
main({ mode, dts, temp: join(dts, ".api-extractor") }, JSON.parse(entries));
