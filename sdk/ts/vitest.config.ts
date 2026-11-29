import { fileURLToPath } from "node:url";
import { configDefaults, defineConfig } from "vitest/config";

// gen/ts keeps its own node_modules for its own test run. Without this alias a test
// process here loads THAT copy of zod for the generated schemas and this package's copy
// for everything else: two Zod majors in one run when the two directories disagree, so
// `npm install --no-save zod@4` here would leave the schemas on Zod 3 and test nothing.
// One copy for the whole process, the one this package installed, in both runs below.
const resolve = {
	alias: [{ find: /^zod$/, replacement: fileURLToPath(new URL("./node_modules/zod", import.meta.url)) }],
};

/** The peer tests: they need a live TLS peer on public address space, so only
 * scripts/peer-suites.sh runs them, with `vitest run --mode peer`. Every other run leaves
 * them out rather than skipping them. */
const PEER_TESTS = "tests/**/*.peer.test.ts";

// The peer run takes one file at a time: a face that dials only port 443 takes a peer on
// that port, and two files serving one at once would collide.
export default defineConfig(({ mode }) => ({
	resolve,
	test:
		mode === "peer"
			? { include: [PEER_TESTS], fileParallelism: false }
			: { exclude: [...configDefaults.exclude, PEER_TESTS] },
}));
