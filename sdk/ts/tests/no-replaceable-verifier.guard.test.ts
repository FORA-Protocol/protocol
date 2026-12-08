// Structural guard: no exported symbol of the TypeScript SDK takes a function that verifies a signature.
//
// A function a caller can pass in place of the SDK's Ed25519 check, one that returns true, turns every
// signature check off. The SDK verifies through its own function (src/ed25519.ts), which uses
// crypto.subtle where the runtime has Ed25519 and a bundled verifier where it does not, and which nothing
// public names. This guard reads the committed API reports (sdk/ts/api), which hold every symbol an entry
// point exports with its type, and fails on a function type that takes bytes or a key and answers a
// boolean: the shape of a signature check, whatever it is called. Signing primitives, which are custody,
// stay injectable, and the one function a caller passes that answers a boolean without a key or bytes
// (a predicate over a request, an allowlist, a revocation test over a thumbprint) is not that shape.
//
// The API gate keeps the reports true to the code, so reading them is reading the exports.

import { readdirSync, readFileSync } from "node:fs";
import { describe } from "vitest";
import { here } from "./harness/paths.ts";
import { expect, test } from "./harness/test.ts";

/** Each function type in `report` that takes a key or bytes and answers a boolean, as its text. */
function signatureChecks(report: string): string[] {
	const found: string[] = [];
	for (const m of report.matchAll(
		/\(([^()]*)\)\s*=>\s*(?:Promise<boolean>|boolean\b)(?:\s*\|\s*(?:Promise<boolean>|boolean\b))?/g,
	)) {
		if (/\b(?:Uint8Array|CryptoKey|BufferSource|ArrayBuffer)\b/.test(m[1] ?? "")) found.push(m[0]);
	}
	return found;
}

/** Every API report under sdk/ts/api, as [path, text]. */
function reports(): [string, string][] {
	const root = here("../api/");
	const walk = (dir: string): string[] =>
		readdirSync(`${root}${dir}`, { withFileTypes: true }).flatMap((e) =>
			e.isDirectory() ? walk(`${dir}${e.name}/`) : e.name.endsWith(".api.md") ? [`${dir}${e.name}`] : [],
		);
	return walk("").map((path) => [path, readFileSync(`${root}${path}`, "utf8")]);
}

describe("no exported symbol takes a function that verifies a signature", () => {
	test("the reports are read", () => {
		expect(reports().length).toBeGreaterThan(20);
	});

	test("no report holds one", () => {
		const found = reports().flatMap(([path, text]) => signatureChecks(text).map((check) => `${path}: ${check}`));
		expect(found).toEqual([]);
	});

	// What the check must catch, written as the replaceable verifiers the SDK once exported.
	test.each([
		[
			"a verifier option on a resolver",
			"verifyEd25519?: (publicKey: Uint8Array<ArrayBuffer>, signature: Uint8Array<ArrayBuffer>, message: Uint8Array<ArrayBuffer>) => Promise<boolean>;",
		],
		[
			"a verifier type",
			"export type Ed25519Verify = (publicKey: Uint8Array<ArrayBuffer>, signature: Uint8Array<ArrayBuffer>, message: Uint8Array<ArrayBuffer>) => Promise<boolean>;",
		],
		[
			"a synchronous verifier over a CryptoKey",
			"verify?: (key: CryptoKey, message: Uint8Array<ArrayBuffer>, sig: Uint8Array<ArrayBuffer>) => Promise<boolean> | boolean;",
		],
	])("catches %s", (_, declaration) => {
		expect(signatureChecks(declaration)).toHaveLength(1);
	});

	test.each([
		["a predicate over a request", "predicate?: (req: OutboundRequest) => boolean;"],
		["an allowlist", "allow?: (id: string) => boolean;"],
		["a revocation test over a thumbprint", "revoked: (thumbprint: string) => boolean;"],
		["a signer, which is custody", "sign: (message: Uint8Array<ArrayBuffer>) => Promise<Uint8Array<ArrayBuffer>>;"],
	])("passes %s", (_, declaration) => {
		expect(signatureChecks(declaration)).toEqual([]);
	});
});
