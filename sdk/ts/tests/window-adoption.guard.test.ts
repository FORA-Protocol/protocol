import { describe } from "vitest";
import { sourceText } from "./harness/paths.ts";
import { expect, test } from "./harness/test.ts";

// Structural guard for the injectable-Window adoption.
//
// DISEASE: a sign site that mints a signature's (created, expires) pair by inline
// now+ttl arithmetic (e.g. `const expires = nowSec + opts.ttlSec`) instead of
// sourcing it from the injectable Window (clockWindow, or the deprecated
// monotonicWindow, now identical to it). Inline mint cannot be swapped for a test
// clock or another window, and re-derives the floor/ttl contract per-site, drifting
// from the Go .Unix() semantics. signInbound was migrated to the Window; this guard pins it stays.
//
// SCOPE — the sign-side mint site (core/sign.ts::signInbound). The verify side
// PARSES created/expires from the wire (not a mint) and is intentionally NOT
// guarded. Whitespace-tolerant regex; the "would-be-missed" meta-test feeds a
// reformatted inline mint.

interface SiteGuard {
	file: string;
	forbidden: RegExp[];
	required: RegExp[];
}

function evalSite(source: string, guard: SiteGuard): string[] {
	const out: string[] = [];
	for (const re of guard.forbidden) {
		if (re.test(source)) out.push(`${guard.file}: forbidden inline now+ttl mint ${re}`);
	}
	for (const re of guard.required) {
		if (!re.test(source)) out.push(`${guard.file}: missing Window adoption ${re}`);
	}
	return out;
}

const SIGN_GUARD: SiteGuard = {
	file: "core/sign.ts",
	// The pre-migration inline form: nowSec + (opts.ttlSec ?? DEFAULT...).
	forbidden: [/nowSec\s*\+\s*\(?\s*opts\.ttlSec/],
	// The Window must be imported and invoked for (created, expires).
	required: [/from\s+["']\.\/window/, /window\(\)/],
};

describe("injectable-Window adoption structural guard", () => {
	test("signInbound sources (created, expires) from the Window, not an inline now+ttl mint", () => {
		expect(evalSite(sourceText("core/sign.ts"), SIGN_GUARD)).toEqual([]);
	});

	test("window.ts exports both clockWindow and monotonicWindow", () => {
		const src = sourceText("core/window.ts");
		expect(/export\s+function\s+clockWindow/.test(src)).toBe(true);
		expect(/export\s+function\s+monotonicWindow/.test(src)).toBe(true);
	});

	// --- meta-tests -----------------------------------------------------------
	test("[meta positive] catches an inline now+ttl mint", () => {
		const bad = "const expires = nowSec + (opts.ttlSec ?? DEFAULT_POP_TTL_SEC);\nconst window = null;";
		expect(evalSite(bad, SIGN_GUARD).length).toBeGreaterThan(0);
	});

	test("[meta negative] passes the Window-sourced form", () => {
		const good = ['import { clockWindow } from "./window.ts";', "const [created, expires] = window();"].join("\n");
		expect(evalSite(good, SIGN_GUARD)).toEqual([]);
	});

	test("[meta would-be-missed] catches a reformatted inline mint a naive substring would slip", () => {
		const reformatted = [
			'import { clockWindow } from "./window.ts";',
			"const window2 = () => 0;",
			"const expires = nowSec  +  ( opts.ttlSec ?? D );", // extra spaces
			"window();",
		].join("\n");
		const violations = evalSite(reformatted, SIGN_GUARD);
		expect(violations.length).toBe(1);
		expect(violations[0]).toContain("forbidden inline now+ttl mint");
	});
});
