// Run API Extractor over the entry points it is given, and print one JSON line per entry
// point: its export subpath, its source file, its report's path relative to the reports
// folder, the report API Extractor generated, the warnings and errors it reported, the
// names it exports, and its forgotten exports. scripts/gates/api_diff.py runs it, chooses the entry points,
// and compares each generated report with the committed one.
//
// Each entry point's declarations are read from the setup's `dts` folder, which mirrors
// the repository's layout (tsc writes them there). One TypeScript program is built for
// all of them and shared, so the declarations are parsed once, under the analysis
// tsconfig api_diff.py writes for tsc and for this driver alike. The report of
// `./core/sign` is `core/sign.api.md`. API Extractor writes every report into a
// temporary folder only: the driver never writes into sdk/ts/api.
//
// API Extractor's analysis messages and its documentation messages are turned off but
// one: ae-forgotten-export, its own check for a declaration that an entry point's API
// names and that the entry point does not export, so that no report holds its members.
// The doc model is written, with its forgotten exports, only so that API Extractor
// checks the declarations a forgotten one names too, and so that each forgotten one's
// source file can be read from it. A forgotten export that another entry point
// exports is dropped, matched by source file and name: on the exported side the
// declaration each export resolves to, under its own name whatever name it is exported
// as; on the forgotten side API Extractor's name, without the `_N` suffix it adds to
// tell two names apart (`Window_2`). That matching is the only rule the driver adds.
//
// Usage:  node scripts/gates/api-extractor.mjs SETUP
//         SETUP is the JSON object the Setup type below describes; each of its entries
//         is {"subpath": "./core", "source": "sdk/ts/core/verifier.ts"}.

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, join, relative as relativeTo } from "node:path";
import { CompilerState, Extractor, ExtractorConfig, ExtractorLogLevel } from "@microsoft/api-extractor";

// The doc model's reader and the compiler, the ones API Extractor runs with.
const fromApiExtractor = createRequire(import.meta.resolve("@microsoft/api-extractor"));
/** @type {typeof import("@microsoft/api-extractor-model")} */
const model = fromApiExtractor("@microsoft/api-extractor-model");
/** @type {typeof import("typescript")} */
const ts = fromApiExtractor("typescript");

/**
 * What api_diff.py passes: the repository root, the folder of the emitted
 * declarations, the analysis tsconfig, the manifest whose package the reports name,
 * and the entry points.
 *
 * @typedef {{ root: string, dts: string, tsconfig: string, packageJson: string,
 *   entries: { subpath: string, source: string }[] }} Setup
 */

const FORGOTTEN = "ae-forgotten-export";
// The symbol an ae-forgotten-export message names, quoted in its text.
const FORGOTTEN_NAME = /^The symbol "(.+)" needs to be exported by the entry point /;
const off = { logLevel: ExtractorLogLevel.None, addToApiReportFile: false };

/**
 * One entry point's API Extractor configuration. Its report is compared with the copy
 * API Extractor writes, in the same temporary folder, so API Extractor's own report
 * check never fires; api_diff.py compares the committed report byte for byte.
 *
 * @param {Setup} setup
 * @param {string} temp
 * @param {{ subpath: string, source: string }} entry
 */
function configure(setup, temp, { subpath, source }) {
	const report = `${subpath.slice(2)}.api.md`;
	const dts = join(setup.dts, source.replace(/\.ts$/, ".d.ts"));
	const folder = dirname(join(temp, report));
	const config = ExtractorConfig.prepare({
		configObject: {
			projectFolder: setup.dts,
			newlineKind: "lf",
			mainEntryPointFilePath: dts,
			compiler: {
				overrideTsconfig: { extends: setup.tsconfig, compilerOptions: { noEmit: true }, files: [dts] },
			},
			apiReport: { enabled: true, reportFileName: basename(report), reportFolder: folder, reportTempFolder: folder },
			docModel: { enabled: true, apiJsonFilePath: join(temp, `${report}.json`), includeForgottenExports: true },
			dtsRollup: { enabled: false },
			tsdocMetadata: { enabled: false },
			messages: {
				extractorMessageReporting: {
					default: off,
					[FORGOTTEN]: { logLevel: ExtractorLogLevel.Warning, addToApiReportFile: false },
				},
				tsdocMessageReporting: { default: off },
				compilerMessageReporting: { default: { logLevel: ExtractorLogLevel.Warning } },
			},
		},
		configObjectFullPath: join(setup.dts, "api-extractor.json"),
		packageJsonFullPath: setup.packageJson,
	});
	return { subpath, source, report, config };
}

/**
 * The source file of each forgotten export in an entry point's doc model, by the name
 * API Extractor gives it: the declaration file's path from the declarations' folder,
 * ending in .ts.
 *
 * @param {string} json
 */
function forgottenSources(json) {
	/** @type {Map<string, string>} */
	const found = new Map();
	const [entryPoint] = new model.ApiModel().loadPackage(json).entryPoints;
	for (const item of entryPoint?.members ?? []) {
		if (!model.ApiExportedMixin.isBaseClassOf(item) || item.isExported) continue;
		const file = item instanceof model.ApiDeclaredItem ? (item.fileUrlPath ?? "") : "";
		found.set(item.displayName, file.replace(/\.d\.ts$/, ".ts"));
	}
	return found;
}

/**
 * What the driver asks the type checker of API Extractor's program: each entry point's
 * exports, with the name it exports each under (a declaration API Extractor renamed in
 * its report keeps its own name); the declaration an export resolves to, keyed
 * `SOURCE#NAME` by its source file and its own name there; and whether a declaration
 * file itself declares a name, as the checker's scope there lists it.
 *
 * @param {import("typescript").Program} program
 * @param {string} dts the folder of the emitted declarations
 */
function typeChecker(program, dts) {
	const checker = program.getTypeChecker();
	const scopeFlags = ts.SymbolFlags.Type | ts.SymbolFlags.Value | ts.SymbolFlags.Namespace;
	return {
		/** @param {string} file */
		exportsOf: (file) => {
			const source = program.getSourceFile(file);
			const module = source && checker.getSymbolAtLocation(source);
			return module ? checker.getExportsOfModule(module) : [];
		},
		/** @param {import("typescript").Symbol} symbol */
		declarationKey: (symbol) => {
			const target = symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol;
			const file = target.declarations?.[0]?.getSourceFile().fileName ?? "";
			return `${relativeTo(dts, file).replace(/\.d\.ts$/, ".ts")}#${target.name}`;
		},
		/** @param {string} source @param {string} name */
		declares: (source, name) => {
			const file = program.getSourceFile(join(dts, source.replace(/\.ts$/, ".d.ts")));
			if (file === undefined) return false;
			return checker
				.getSymbolsInScope(file, scopeFlags)
				.some((s) => s.name === name && s.declarations?.some((d) => d.getSourceFile() === file));
		},
	};
}

/**
 * Run each entry point, and print its JSON line once every entry point's exports are
 * known.
 *
 * @param {Setup} setup
 */
function main(setup) {
	const temp = join(setup.dts, ".api-extractor");
	// A message names files by absolute path, under temporary directories; the tree's
	// and the declarations' prefixes are dropped, so a message reads the same every run.
	/** @param {string} text */
	const relative = (text) => text.replaceAll(`${setup.dts}/`, "").replaceAll(`${setup.root}/`, "");
	const entries = setup.entries.map((entry) => configure(setup, temp, entry));
	const first = entries[0];
	if (first === undefined) throw new Error("no entry point was given");
	const compilerState = CompilerState.create(first.config, {
		additionalEntryPoints: entries.map((e) => e.config.mainEntryPointFilePath),
	});
	const { exportsOf, declarationKey, declares } = typeChecker(
		/** @type {import("typescript").Program} */ (compilerState.program),
		setup.dts,
	);
	const exported = new Set();
	const rows = entries.map(({ subpath, source, report, config }) => {
		/** @type {{ id: string, level: string, category: string, text: string }[]} */
		const messages = [];
		/** @type {string[]} */
		const named = [];
		Extractor.invoke(config, {
			compilerState,
			localBuild: false,
			messageCallback: (m) => {
				m.handled = true;
				if (m.logLevel !== ExtractorLogLevel.Warning && m.logLevel !== ExtractorLogLevel.Error) return;
				const name = m.messageId === FORGOTTEN ? FORGOTTEN_NAME.exec(m.text)?.[1] : undefined;
				if (name !== undefined) named.push(name);
				else messages.push({ id: m.messageId, level: m.logLevel, category: m.category, text: relative(m.text) });
			},
		});
		const sources = forgottenSources(config.apiJsonFilePath);
		const forgotten = named.map((name) => ({ name, source: sources.get(name) ?? "" }));
		const text = readFileSync(join(temp, report), "utf8");
		const symbols = exportsOf(config.mainEntryPointFilePath);
		for (const symbol of symbols) exported.add(declarationKey(symbol));
		return { entry: subpath, source, report, text, messages, exports: symbols.map((s) => s.name), forgotten };
	});
	for (const row of rows) {
		// A forgotten export's name is API Extractor's: a declaration it renamed carries
		// the `_N` suffix it added (Window_2), so its own name is the name without it,
		// unless its file declares the full name itself.
		row.forgotten = row.forgotten.filter((f) => {
			if (exported.has(`${f.source}#${f.name}`)) return false;
			const own = f.name.replace(/_\d+$/, "");
			return own === f.name || declares(f.source, f.name) || !exported.has(`${f.source}#${own}`);
		});
		process.stdout.write(`${JSON.stringify(row)}\n`);
	}
}

const [given, ...extra] = process.argv.slice(2);
/** @type {Setup | undefined} */
const setup = given === undefined || extra.length > 0 ? undefined : JSON.parse(given);
if (setup === undefined) {
	process.stderr.write("usage: node scripts/gates/api-extractor.mjs SETUP\n");
	process.exit(2);
}
main(setup);
