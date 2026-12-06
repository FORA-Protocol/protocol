// Bundles edge code as a runtime's build would, and builds a vm context holding the globals that runtime has.

import { createRequire } from "node:module";
import vm from "node:vm";
import { here } from "./paths.ts";

const require = createRequire(import.meta.url);
const esbuild = require("esbuild") as typeof import("esbuild");

/** The package conditions a Cloudflare Workers build resolves. */
export const WORKERS_CONDITIONS = ["workerd", "worker", "browser"] as const;

/** The package conditions a Fastly Compute build resolves. */
export const FASTLY_CONDITIONS = ["fastly", "worker", "browser"] as const;

/** Every global Fastly Compute's JavaScript runtime declares (@fastly/js-compute 3.43.1,
 * types/globals.d.ts). AbortController and AbortSignal are not among them, and its
 * RequestInit takes no signal. */
export const FASTLY_GLOBAL_NAMES: readonly string[] = [
	"addEventListener",
	"atob",
	"Backend",
	"Blob",
	"btoa",
	"CacheOverride",
	"clearInterval",
	"clearTimeout",
	"CompressionStream",
	"ConfigStore",
	"console",
	"crypto",
	"Crypto",
	"CryptoKey",
	"DecompressionStream",
	"Dictionary",
	"Event",
	"EventTarget",
	"fastly",
	"fetch",
	"File",
	"FormData",
	"Headers",
	"KVStore",
	"location",
	"onfetch",
	"performance",
	"Performance",
	"queueMicrotask",
	"ReadableStream",
	"ReadableStreamDefaultController",
	"ReadableStreamDefaultReader",
	"Request",
	"Response",
	"self",
	"setInterval",
	"setTimeout",
	"structuredClone",
	"SubtleCrypto",
	"TextDecoder",
	"TextEncoder",
	"TransformStream",
	"TransformStreamDefaultController",
	"URL",
	"URLSearchParams",
	"WorkerLocation",
	"WritableStream",
	"WritableStreamDefaultController",
	"WritableStreamDefaultWriter",
];

/** How one in-memory module is bundled. */
export interface BundleOptions {
	/** The package conditions the runtime's build resolves. */
	conditions: readonly string[];
	/** "iife" for a probe a context runs, "esm" for a bundle that is only read. */
	format: "iife" | "esm";
	/** Globals replaced as esbuild's define replaces them. */
	define?: Record<string, string>;
	/** Packages left out of the bundle. */
	external?: string[];
	/** Minify, as a production build does. */
	minify?: boolean;
}

/** One bundle: its text, its size in bytes, and the input files that contribute bytes. */
export interface Bundle {
	text: string;
	bytes: number;
	inputs: string[];
}

/** bundleSource bundles `source`, a module whose imports name absolute paths, into one
 * script. */
export async function bundleSource(source: string, opts: BundleOptions): Promise<string> {
	return (await bundle(source, opts)).text;
}

/** bundle bundles `source` as bundleSource does, and also reports its size and the inputs
 * that contribute to it. */
export async function bundle(source: string, opts: BundleOptions): Promise<Bundle> {
	const external = opts.external ?? [];
	const out = await esbuild.build({
		stdin: { contents: source, resolveDir: here("."), loader: "ts" },
		bundle: true,
		write: false,
		format: opts.format,
		platform: "neutral",
		conditions: [...opts.conditions],
		mainFields: ["module", "main"],
		// One zod for the bundle, the one this package installed (vitest.config.ts says why).
		// An alias names zod by path, which an external "zod" would no longer match, so a
		// bundle that leaves zod out takes no alias.
		...(external.includes("zod") ? {} : { alias: { zod: here("../node_modules/zod") } }),
		...(opts.define !== undefined ? { define: opts.define } : {}),
		minify: opts.minify ?? false,
		metafile: true,
		external,
		logLevel: "silent",
	});
	const file = out.outputFiles[0];
	const output = Object.values(out.metafile.outputs)[0];
	if (file === undefined || output === undefined) throw new Error("esbuild produced no output");
	return {
		text: file.text,
		bytes: file.contents.byteLength,
		inputs: Object.entries(output.inputs)
			.filter(([, v]) => v.bytesInOutput > 0)
			.map(([k]) => k),
	};
}

/** bundleProbe bundles a probe into one script a context can run, as an esbuild build for
 * a runtime resolving `conditions` would. */
export const bundleProbe = (source: string, conditions: readonly string[]): Promise<string> =>
	bundleSource(source, { conditions, format: "iife" });

/** The module code both edge probes open with: the documents the readers are driven over (a
 * manifest, a license text, a revocation list) and `sha256`, the `uri_digest` of a text. Each
 * probe is a template that starts with this and reads those names. */
export const PROBE_DOCUMENTS = `
import { bytesToHex } from ${JSON.stringify(here("../src/hex.ts"))};
import { utf8Bytes } from ${JSON.stringify(here("../src/base64url.ts"))};
import { WellKnownManifestVersion } from ${JSON.stringify(here("../src/wire.ts"))};

const MANIFEST = JSON.stringify({
	ver: WellKnownManifestVersion,
	role: "ROLE_PUBLISHER",
	domain: "pub.example",
	exchanges: [{ domain: "x.example", endpoint: "https://x.example", relationship: "PROVIDER_RELATIONSHIP_DIRECT" }],
});
const LICENSE = "Licensed for retrieval-augmented answers.\\n";
const REVOCATIONS = '{"as_of":"2026-05-01T12:00:00Z","revoked":[]}';

async function sha256(text) {
	return "sha256:" + bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8Bytes(text))));
}
`;

/** The globals a Worker has that the readers reach. There is no ReadableStream among them,
 * as the reader's bounds must not need one. Read at the call, so a context made after
 * vi.useFakeTimers() runs on the fake timers. */
export function workersGlobals(): Record<string, unknown> {
	return {
		Response,
		Headers,
		Request,
		URL,
		URLSearchParams,
		TextEncoder,
		TextDecoder,
		crypto,
		console,
		setTimeout,
		clearTimeout,
		AbortController,
		AbortSignal,
		atob,
		btoa,
		structuredClone,
		queueMicrotask,
	};
}

/** The globals of FASTLY_GLOBAL_NAMES that Node can supply, and no other. Read at the call,
 * as workersGlobals is. */
export function fastlyGlobals(): Record<string, unknown> {
	const host = globalThis as Record<string, unknown>;
	return Object.fromEntries(FASTLY_GLOBAL_NAMES.filter((name) => name in host).map((name) => [name, host[name]]));
}

/** sandbox is a context holding `globals` and nothing else. Code generation from strings is
 * refused, as Workers refuses it, which is at least as strict as either runtime. */
export function sandbox(globals: Record<string, unknown>): vm.Context {
	return vm.createContext(globals, { codeGeneration: { strings: false, wasm: false } });
}

/** What a runtime without Ed25519 in crypto.subtle throws for it. */
export function notSupported(): Error {
	return Object.assign(new Error("Unrecognized name."), { name: "NotSupportedError" });
}

const isEd25519 = (algorithm: unknown): boolean =>
	(typeof algorithm === "string" ? algorithm : (algorithm as { name?: string } | undefined)?.name) === "Ed25519";

/** A crypto whose crypto.subtle is the host's for everything but Ed25519, which it refuses with
 * `failure`, recording each such call in `attempts`: what Fastly Compute has. */
export function cryptoWithoutEd25519(attempts: string[], failure: () => Error) {
	const real = crypto.subtle;
	const subtle = {
		digest: (algorithm: AlgorithmIdentifier, data: BufferSource) => real.digest(algorithm, data),
		importKey: async (
			format: "raw",
			data: BufferSource,
			algorithm: unknown,
			extractable: boolean,
			usages: KeyUsage[],
		) => {
			if (isEd25519(algorithm)) {
				attempts.push("importKey");
				throw failure();
			}
			return real.importKey(format, data, algorithm as Algorithm, extractable, usages);
		},
		verify: async (algorithm: unknown) => {
			attempts.push("verify");
			throw isEd25519(algorithm) ? failure() : new Error("this sandbox verifies nothing but Ed25519 through the host");
		},
		sign: async () => {
			attempts.push("sign");
			throw failure();
		},
		generateKey: async () => {
			attempts.push("generateKey");
			throw failure();
		},
	};
	return { subtle, getRandomValues: (array: Uint8Array<ArrayBuffer>) => crypto.getRandomValues(array) };
}
