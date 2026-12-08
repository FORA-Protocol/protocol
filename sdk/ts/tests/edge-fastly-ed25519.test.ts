// Verification on a runtime whose crypto.subtle has no Ed25519, which is Fastly Compute's.
//
// The SDK verifies through one internal function, src/ed25519.ts, which probes crypto.subtle once
// per process and, where Ed25519 is not supported there, verifies with the verifier bundled with
// the package. This test bundles every public verifier the Ed25519 corpora reach (offers,
// signed URLs, delivery proofs, request signatures and key-directory responses) as a Fastly build
// resolves them, runs them in a context whose crypto.subtle refuses Ed25519 as that runtime's
// does, and requires the verdict of every row, refusal tokens included, to be the verdict WebCrypto
// gives, byte for byte.
//
// What stands behind the equality: the sandbox counts every Ed25519 call it refuses, so a verifier
// that quietly used crypto.subtle would show; the probe is made once however many rows are
// verified; and a probe that fails for any reason but "not supported" refuses every signature
// instead of verifying with the bundled verifier.

import vm from "node:vm";
import { beforeAll, describe } from "vitest";
import { allVerdicts, type Verdicts } from "./harness/corpus-verdicts.ts";
import {
	bundleProbe,
	cryptoWithoutEd25519,
	FASTLY_CONDITIONS,
	fastlyGlobals,
	notSupported,
	sandbox,
} from "./harness/edge-sandbox.ts";
import { here } from "./harness/paths.ts";
import { expect, test } from "./harness/test.ts";
import { viewAs } from "./harness/view.ts";

const PROBE = `
import { allVerdicts } from ${JSON.stringify(here("harness/corpus-verdicts.ts"))};
globalThis.allVerdicts = allVerdicts;
`;

interface Probe {
	allVerdicts(): Promise<Verdicts>;
}

let bundle = "";

beforeAll(async () => {
	bundle = await bundleProbe(PROBE, FASTLY_CONDITIONS);
}, 60_000);

/** The verdicts of every corpus row, in a Fastly-like context whose crypto refuses Ed25519 with `failure`. */
async function fastlyVerdicts(failure: () => Error): Promise<{ verdicts: Verdicts; attempts: string[] }> {
	const attempts: string[] = [];
	const context = sandbox({ ...fastlyGlobals(), crypto: cryptoWithoutEd25519(attempts, failure) });
	vm.runInContext(bundle, context);
	return { verdicts: await viewAs<Probe>(context).allVerdicts(), attempts };
}

/** Whether a verdict is the acceptance of its row, in the spelling of corpus-verdicts.ts. */
const accepting = (verdict: string): boolean =>
	/(^1 verified|valid=true|ok=true|^verified .+)/.test(verdict) && !verdict.startsWith("0 verified");

describe("verification where crypto.subtle has no Ed25519", () => {
	test("gives every row of the Ed25519 corpora the verdict WebCrypto gives, probing once", async () => {
		const onWebCrypto = await allVerdicts();
		const { verdicts, attempts } = await fastlyVerdicts(notSupported);

		expect(Object.keys(onWebCrypto).length, "the corpora hold rows").toBeGreaterThan(50);
		expect(verdicts).toEqual(onWebCrypto);
		// A positive control: rows that verify, and rows that refuse for each reason a verifier has, were
		// compared, so the equality is not the equality of two verifiers that refuse everything.
		const verified = Object.values(onWebCrypto).filter(accepting).length;
		expect(verified, "no row verifies").toBeGreaterThan(20);
		expect(Object.values(onWebCrypto).length - verified, "no row is refused").toBeGreaterThan(20);
		// One probe for the process: every call after it went to the bundled verifier, none to the runtime.
		expect(attempts).toEqual(["importKey"]);
	});

	test("refuses every signature when the probe fails for a reason other than 'not supported'", async () => {
		const onWebCrypto = await allVerdicts();
		const { verdicts, attempts } = await fastlyVerdicts(() => new TypeError("the runtime failed"));

		// A runtime that cannot be told supports Ed25519 or not is not one to fall back on: the verdicts of
		// every row WebCrypto accepts are refusals, and no verifier ran on the bundled path.
		expect(attempts).toEqual(["importKey"]);
		for (const [row, verdict] of Object.entries(onWebCrypto)) {
			if (accepting(verdict)) expect(accepting(verdicts[row] ?? ""), `${row} was accepted`).toBe(false);
		}
		expect(Object.values(verdicts).filter(accepting)).toEqual([]);
	});
});
