// Run API Extractor over the entry points it is given, and print one JSON line per entry
// point: its export subpath, its source file, its report's path relative to sdk/ts/api,
// the report API Extractor generated, and the warnings and errors it reported.
// scripts/gates/api_diff.py runs it and chooses the entry points.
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
// only the compiler's messages and the report check are reported. So a type that a
// public signature names, but no entry point exports, is not reported (ae-forgotten-
// export), and its declaration is not in any report: docs/architecture/
// adr-004-sdk-api-gates.md records that limit.
//
// Usage:  node scripts/gates/api-extractor.mjs check|write DTS ENTRIES
//         ENTRIES is a JSON list of {"subpath": "./core", "source": "sdk/ts/core/verifier.ts"}.

import { mkdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CompilerState, Extractor, ExtractorConfig, ExtractorLogLevel } from "@microsoft/api-extractor";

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
	for (const { subpath, source, report, config } of entries) {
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
		process.stdout.write(`${JSON.stringify({ entry: subpath, source, report, text, messages })}\n`);
	}
}

const [mode, dts, entries] = process.argv.slice(2);
if ((mode !== "check" && mode !== "write") || !dts || !entries) {
	process.stderr.write("usage: node scripts/gates/api-extractor.mjs check|write DTS ENTRIES\n");
	process.exit(2);
}
main({ mode, dts, temp: join(dts, ".api-extractor") }, JSON.parse(entries));
