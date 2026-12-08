import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// gen/ts keeps its own node_modules for its own test run. Without this alias a test
// process here loads THAT copy of zod for the generated schemas and this package's copy
// for everything else: two Zod majors in one run when the two directories disagree, so
// `npm install --no-save zod@4` here would leave the schemas on Zod 3 and test nothing.
// One copy for the whole process, the one this package installed, in both runs below.
const resolve = {
	alias: [{ find: /^zod$/, replacement: fileURLToPath(new URL("./node_modules/zod", import.meta.url)) }],
};

/** A test that sends a request needs a live TLS peer on public address space, so it runs only
 * under scripts/peer-suites.sh, which runs the whole suite. Every run has the global setup that
 * is the proxy listener no leg may reach (tests/harness/peernet-proxy.ts); where the peer
 * network is absent it starts none, and a test that asks for a peer fails with the command to run. */
export default defineConfig({
	resolve,
	test: { globalSetup: ["tests/harness/peernet-proxy.ts"] },
});
