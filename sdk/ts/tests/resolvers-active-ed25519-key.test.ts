// Behavior suite for activeEd25519Key — the document-order active-key selector
// that complements the thumbprint-keyed WBAKeyResolver.resolve. Byte-parity with
// the Go ActiveEd25519Key / Python active_ed25519_key oracles: iterate the
// directory's keys in DOCUMENT ORDER — UNBOUNDED by default (maxScan is an OPTIONAL
// cap) — return the FIRST window-active well-formed OKP/Ed25519 key whose x
// base64url-decodes to exactly 32 bytes; skip-and-continue past any failing key;
// null when none qualifies. Pure logic over a parsed WBAFile — no HTTP origin.
import { describe } from "vitest";
import { activeEd25519Key, activeEd25519KeyWithExpiry } from "../resolvers/index.ts";
import { encodeBase64Url } from "../src/base64url.ts";
import { captureWarnings } from "./harness/logs.ts";
import {
	ANCHOR_MS,
	activeJwk,
	directory,
	expiredJwk,
	HOUR_MS,
	iso,
	longJwk,
	type WBAFile,
	wbaJwk,
} from "./harness/origin.ts";
import { expect, type Keys, test } from "./harness/test.ts";
import { viewAs } from "./harness/view.ts";

function futureJwk(x: string): Record<string, unknown> {
	return wbaJwk(x, iso(ANCHOR_MS + HOUR_MS), iso(ANCHOR_MS + 2 * HOUR_MS));
}
// Bounds with NO UTC offset (naive/local time). The span straddles ANCHOR, so a
// parser that wrongly accepted an offset-less bound (as bare Date.parse does,
// interpreting it in the host's local zone) would treat this key as ACTIVE —
// the test proves it is rejected (fail closed) rather than selected.
function naiveBoundsJwk(x: string): Record<string, unknown> {
	return {
		...activeJwk(x),
		not_before: "2026-05-01T11:00:00",
		not_after: "2026-05-01T13:00:00",
	};
}

/** Ten retired keys ahead of the one active key, which is the key named "target". */
async function paddedDirectory(keys: Keys) {
	const fillers = await Promise.all(
		Array.from({ length: 10 }, async (_, i) => expiredJwk(String((await keys(`filler-${i}`)).jwk.x))),
	);
	const target = await keys("target");
	return { target, dir: directory([...fillers, activeJwk(String(target.jwk.x))]) };
}

/** A directory with a retired key and a not-yet-valid one, and no active key. */
async function retiredAndFutureDirectory(keys: Keys) {
	return directory([
		expiredJwk(String((await keys("expired")).jwk.x)),
		futureJwk(String((await keys("future")).jwk.x)),
	]);
}

describe("activeEd25519Key", () => {
	test("selects the first active key in document order", async ({ keys }) => {
		const k1 = await keys("k1");
		const k2 = await keys("k2");
		const dir = directory([activeJwk(String(k1.jwk.x)), activeJwk(String(k2.jwk.x))]);
		expect(activeEd25519Key(dir, ANCHOR_MS)).toEqual(k1.pub);
	});

	test("skips a retired key ahead of the active one", async ({ keys }) => {
		const retired = await keys("retired");
		const active = await keys("active");
		const dir = directory([expiredJwk(String(retired.jwk.x)), activeJwk(String(active.jwk.x))]);
		expect(activeEd25519Key(dir, ANCHOR_MS)).toEqual(active.pub);
	});

	test("skips a not-yet-valid key ahead of the active one", async ({ keys }) => {
		const future = await keys("future");
		const active = await keys("active");
		const dir = directory([futureJwk(String(future.jwk.x)), activeJwk(String(active.jwk.x))]);
		expect(activeEd25519Key(dir, ANCHOR_MS)).toEqual(active.pub);
	});

	test("treats an offset-less bound as inactive and continues", async ({ keys }) => {
		const naive = await keys("naive");
		const good = await keys("good");
		const dir = directory([naiveBoundsJwk(String(naive.jwk.x)), activeJwk(String(good.jwk.x))]);
		expect(activeEd25519Key(dir, ANCHOR_MS)).toEqual(good.pub);
	});

	test("yields null when the only key has offset-less bounds", async ({ keys }) => {
		const naive = await keys("naive");
		const dir = directory([naiveBoundsJwk(String(naive.jwk.x))]);
		expect(activeEd25519Key(dir, ANCHOR_MS)).toBeNull();
		expect(activeEd25519KeyWithExpiry(dir, ANCHOR_MS)).toBeNull();
	});

	test("skips a non-OKP key and continues", async ({ keys }) => {
		const bad = await keys("bad");
		const good = await keys("good");
		const dir = directory([{ ...activeJwk(String(bad.jwk.x)), kty: "RSA" }, activeJwk(String(good.jwk.x))]);
		expect(activeEd25519Key(dir, ANCHOR_MS)).toEqual(good.pub);
	});

	test("skips a wrong-crv key and continues", async ({ keys }) => {
		const bad = await keys("bad");
		const good = await keys("good");
		const dir = directory([{ ...activeJwk(String(bad.jwk.x)), crv: "P-256" }, activeJwk(String(good.jwk.x))]);
		expect(activeEd25519Key(dir, ANCHOR_MS)).toEqual(good.pub);
	});

	test("skips an undecodable-x key and continues", async ({ keys }) => {
		const good = await keys("good");
		// "!!!!" is not valid base64url — atob throws, so the decode fails.
		const dir = directory([activeJwk("!!!!"), activeJwk(String(good.jwk.x))]);
		expect(activeEd25519Key(dir, ANCHOR_MS)).toEqual(good.pub);
	});

	test("skips a wrong-length-x key (31 bytes) and continues", async ({ keys }) => {
		const good = await keys("good");
		const shortX = encodeBase64Url(new Uint8Array(31).fill(1));
		const dir = directory([activeJwk(shortX), activeJwk(String(good.jwk.x))]);
		expect(activeEd25519Key(dir, ANCHOR_MS)).toEqual(good.pub);
	});
});

describe("activeEd25519Key", () => {
	test("reaches a valid key at index 10 by the unbounded default", async ({ keys }) => {
		// The former default cap of 10 would have hidden the 11th key; the unbounded
		// default now reaches it — the DoS-by-directory-padding footgun is gone.
		const { target, dir } = await paddedDirectory(keys);
		expect(activeEd25519Key(dir, ANCHOR_MS)).toEqual(target.pub);
		// An explicit bound large enough still reaches it.
		expect(activeEd25519Key(dir, ANCHOR_MS, 11)).toEqual(target.pub);
	});

	test("returns null and logs when an explicit maxScan is exhausted", async ({ keys }) => {
		const { dir } = await paddedDirectory(keys);
		// maxScan 10 is exhausted over the fillers before the index-10 key → null,
		// AND the exhaustion is logged (a valid key beyond the cap is unreachable).
		const { value, warnings } = captureWarnings(() => activeEd25519Key(dir, ANCHOR_MS, 10));
		expect(value).toBeNull();
		expect(warnings.join("\n")).toContain("max_scan");
	});

	test("clamps a negative maxScan to scan-none", async ({ keys }) => {
		// Parity with Go clamp-to-zero / Python max(0, n): a negative bound scans no key
		// even though one is active.
		const active = await keys("active");
		const dir = directory([activeJwk(String(active.jwk.x))]);
		expect(activeEd25519Key(dir, ANCHOR_MS, -1)).toBeNull();
	});

	test("accepts a window-active key with mixed-case kty/crv", async ({ keys }) => {
		// Case-insensitive kty/crv is a deliberate lenient SDK convention (RFC 7517/8037
		// want exact-case OKP / Ed25519); all three SDKs accept it identically.
		const k = await keys("k");
		const dir = directory([{ ...activeJwk(String(k.jwk.x)), kty: "oKp", crv: "ed25519" }]);
		expect(activeEd25519Key(dir, ANCHOR_MS)).toEqual(k.pub);
	});

	test("returns null for a null directory instead of throwing", () => {
		// A null directory is guarded (returns null, never throws), matching Go's nil guard.
		expect(activeEd25519Key(viewAs<WBAFile>(null), ANCHOR_MS)).toBeNull();
		expect(activeEd25519KeyWithExpiry(viewAs<WBAFile>(null), ANCHOR_MS)).toBeNull();
	});

	test("returns null for an empty directory", () => {
		expect(activeEd25519Key(directory([]), ANCHOR_MS)).toBeNull();
	});

	test("returns null when no key is window-active", async ({ keys }) => {
		const dir = await retiredAndFutureDirectory(keys);
		expect(activeEd25519Key(dir, ANCHOR_MS)).toBeNull();
	});
});

describe("activeEd25519KeyWithExpiry", () => {
	test("returns the selected key and its exact not_after", async ({ keys }) => {
		const k1 = await keys("k1");
		const k2 = await keys("k2");
		const first = activeJwk(String(k1.jwk.x));
		const dir = directory([first, activeJwk(String(k2.jwk.x))]);
		const result = activeEd25519KeyWithExpiry(dir, ANCHOR_MS);
		expect(result).not.toBeNull();
		expect(result?.key).toEqual(k1.pub);
		expect(result?.notAfter).toBe(Date.parse(String(first.not_after)));
	});

	test("skips inactive/malformed keys and returns the next active key's not_after", async ({ keys }) => {
		const future = await keys("future");
		const selected = await keys("selected");
		const long = longJwk(String(selected.jwk.x));
		const dir = directory([
			expiredJwk(String((await keys("expired")).jwk.x)),
			futureJwk(String(future.jwk.x)),
			activeJwk("!!!!"), // active window but x is undecodable base64url
			long,
		]);
		const result = activeEd25519KeyWithExpiry(dir, ANCHOR_MS);
		expect(result?.key).toEqual(selected.pub);
		expect(result?.notAfter).toBe(Date.parse(String(long.not_after)));
	});

	test("returns null when no key qualifies", async ({ keys }) => {
		const dir = await retiredAndFutureDirectory(keys);
		expect(activeEd25519KeyWithExpiry(dir, ANCHOR_MS)).toBeNull();
	});

	test("agrees with activeEd25519Key on the selected key", async ({ keys }) => {
		const selected = await keys("selected");
		const dir = directory([expiredJwk(String((await keys("expired")).jwk.x)), longJwk(String(selected.jwk.x))]);
		const plain = activeEd25519Key(dir, ANCHOR_MS);
		const withExpiry = activeEd25519KeyWithExpiry(dir, ANCHOR_MS);
		expect(withExpiry).not.toBeNull();
		expect(plain).toEqual(withExpiry?.key);
	});
});
