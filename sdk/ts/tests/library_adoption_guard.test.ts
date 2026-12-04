import { describe } from "vitest";
import { sourceText } from "./harness/paths.ts";
import { expect, test } from "./harness/test.ts";

// Structural guard for the sdk/ts L1 helpers. It pins that the canonical sdk/ts
// helpers keep composing the generated artifacts + the fixed byte contract, so a
// future edit cannot silently re-introduce what the move to the SDK removed:
// hand-written wire-type mirrors instead of the generated gen/ts schemas, or a
// drifted canonical thumbprint JWK string.
//
// SCOPE — deliberately sdk/ts/src and sdk/ts/core ONLY: this SDK's own sources.
// Code in other repositories is outside it.
//
// The behavioral guard for byte-parity is the parity suite
// (thumbprint/signedurl-pop/crossfield .parity.test.ts vs the Go oracle
// vectors); this file adds a source-level guard beside it.

// siteGuard mirrors the sdk/go guard's shape: forbidden substrings are disease
// instances that must be ABSENT; required substrings are the canonical
// composition markers that must be PRESENT.
interface SiteGuard {
	file: string;
	forbidden: string[];
	required: string[];
}

// evalSite is the pure predicate (extracted so the meta-tests can exercise the
// guard logic against synthetic source without touching the real files). It
// returns one message per violation.
export function evalSite(src: string, g: SiteGuard): string[] {
	const violations: string[] = [];
	for (const bad of g.forbidden) {
		if (src.includes(bad)) {
			violations.push(
				`${g.file} still contains disease instance ${JSON.stringify(bad)}; it must compose the generated artifact instead`,
			);
		}
	}
	for (const req of g.required) {
		if (!src.includes(req)) {
			violations.push(
				`${g.file} is missing the canonical marker ${JSON.stringify(req)}; the port's contract was broken`,
			);
		}
	}
	return violations;
}

describe("sdk/ts library-adoption guard", () => {
	test("thumbprint.ts preserves the fixed RFC 7638 canonical JWK byte contract", () => {
		// The exact member order / literal is the cross-language byte contract
		// (Go go-jose + Python emit the same string). A reorder or reformat here
		// silently breaks byte-parity with the oracle.
		const violations = evalSite(sourceText("src/thumbprint.ts"), {
			file: "thumbprint.ts",
			forbidden: [],
			required: [`{"crv":"Ed25519","kty":"OKP","x":"`],
		});
		expect(violations).toEqual([]);
	});

	test("crossfield.ts composes the generated gen/ts schemas (does not fork them)", () => {
		// The cross-field layer must .refine() ONTO the generated <Message>Schema,
		// never hand-declare a parallel z.object() wire mirror.
		const violations = evalSite(sourceText("src/crossfield.ts"), {
			file: "crossfield.ts",
			forbidden: [],
			required: [`../../gen/ts/wire/schemas.ts`],
		});
		expect(violations).toEqual([]);
	});

	// ---- Meta-tests: prove the guard both CATCHES a regression (positive) and
	// PASSES clean source (negative). Substring-based, so there is no regex-slip
	// case to cover. ----

	const synthetic: SiteGuard = {
		file: "synthetic.ts",
		forbidden: ["z.object({ crv: z.literal"],
		required: [`../../gen/ts/wire/schemas.ts`],
	};

	test("meta: catches a re-introduced wire-mirror + dropped generated import", () => {
		const bad = `const Jwk = z.object({ crv: z.literal("Ed25519") });\n`;
		// both a forbidden hand-rolled mirror AND the missing generated import
		expect(evalSite(bad, synthetic)).toHaveLength(2);
	});

	test("meta: passes clean composed source", () => {
		const good = `import { LicenseSchema } from "../../gen/ts/wire/schemas.ts";\n`;
		expect(evalSite(good, synthetic)).toHaveLength(0);
	});
});

// ---- sdk/ts/core transport-neutrality guard ----
//
// Mirror of the Go core "no connectrpc import" guard (sdk/go/core
// library_adoption_guard_test.go). The L2 CORE must impose NOTHING beyond the web
// standard (WebCrypto + Fetch): NO framework import — no Hono, no Connect-ES. The
// framework binding (sdk/ts/hono) depends on core, never the reverse, so the
// forbidden imports are the FRAMEWORK names in the CORE files, and the required
// marker is that the offer-verify core composes a vetted JCS lib rather than
// hand-rolling canonicalization.

describe("sdk/ts/core transport-neutrality guard", () => {
	test("core/verifier.ts imports NO framework (no hono, no connect-es) and uses a vetted JCS lib", () => {
		const violations = evalSite(sourceText("core/verifier.ts"), {
			file: "core/verifier.ts",
			forbidden: ['from "hono', 'from "@connectrpc', 'from "@hono'],
			// Never hand-roll canonicalization — compose the vetted JCS npm lib.
			required: ['from "canonicalize"'],
		});
		expect(violations).toEqual([]);
	});

	test("core/sign.ts imports NO framework (Fetch/WebCrypto only)", () => {
		const violations = evalSite(sourceText("core/sign.ts"), {
			file: "core/sign.ts",
			forbidden: ['from "hono', 'from "@connectrpc', 'from "@hono'],
			required: [],
		});
		expect(violations).toEqual([]);
	});

	test("the hono binding depends on core (one-directional), not the reverse", () => {
		// The binding MAY reference core; the core MUST NOT reference the binding.
		const core = sourceText("core/verifier.ts") + sourceText("core/sign.ts");
		expect(core.includes("../hono/")).toBe(false);
	});
});
