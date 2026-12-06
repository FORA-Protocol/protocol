// Cross-language revocation-set-membership parity (TypeScript side).
//
// sdk/ts `revoked(keyId, directory)` MUST reproduce the sdk/go oracle's verdict for
// every case in sdk/go/resolvers/testdata/revocation-membership-vectors.json. The
// vector carries two served WBA directories, each with its keys, its own revocation
// snapshot (as_of + revoked thumbprints) and a prime thumbprint resolved to load that
// snapshot, and labelled (thumbprint, directory) cases with the expected verdict.
// This test serves each directory on its own origin on the peer network,
// resolves every prime thumbprint in the order the vector lists them, then asserts
// `revoked(tp, directory)` matches the oracle for EVERY case. Directory B lists no
// key and its list names directory A's key, so the corpus pins the load-bearing rule:
// a list answers only for its own directory, and A's key still resolves against A
// after B's list has loaded.
//
// A directory is served signed by every key it lists, as the profile requires: the Go
// emitter derives A's key from the fixed seed "present.v1" (zero-padded to 32 bytes),
// so the test takes the same seed from `keys.fromSeed`. B lists no key, so it has nothing to sign.
import { describe } from "vitest";
import vector from "../../go/resolvers/testdata/revocation-membership-vectors.json";
import { createWBAKeyResolver } from "../resolvers/index.ts";
import { utf8Bytes } from "../src/base64url.ts";
import { ACCEPTED } from "./harness/corpus.ts";
import { bytesToHex } from "./harness/keys.ts";
import { type Origin, REVOCATION_PATH, revocations, wbaDirectory, wbaJwk } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

interface RevMembershipDirectory {
	directory: string;
	directory_keys: { x: string; not_before: string; not_after: string }[];
	revoked: string[];
	prime_thumbprint: string;
	prime_resolves: boolean;
}
interface RevMembershipCase {
	label: string;
	thumbprint: string;
	directory: string;
	form: "origin" | "bare";
	expected_revoked: boolean;
	outcome: string;
}
interface RevMembershipVector {
	as_of: string;
	setup: { directories: RevMembershipDirectory[] };
	cases: RevMembershipCase[];
}

const vec = vector as RevMembershipVector;

describe("sdk/ts revoked() matches the sdk/go revocation-membership oracle", () => {
	test("has a non-empty case corpus over two directories", () => {
		expect(vec.cases.length).toBeGreaterThan(0);
		expect(new Set(vec.setup.directories.map((d) => d.directory))).toEqual(new Set(["A", "B"]));
	});

	test("reproduces the oracle verdict for every labelled case", async ({ keys, origins, clock }) => {
		const seed = new Uint8Array(32);
		seed.set(utf8Bytes("present.v1"));
		const present = await keys.fromSeed(bytesToHex(seed));
		expect(vec.setup.directories.flatMap((d) => d.directory_keys.map((k) => k.x))).toEqual([present.jwk.x]);

		const served = new Map<string, Origin>();
		for (const [i, d] of vec.setup.directories.entries()) {
			const origin = await origins(i === 0 ? "publisher" : "exchange");
			served.set(d.directory, origin);
			const window = d.directory_keys[0];
			const member = (x: string) => wbaJwk(x, window?.not_before ?? "", window?.not_after ?? "");
			origin.directory(wbaDirectory(window === undefined ? [] : [present], origin.urlFor(REVOCATION_PATH), member));
			origin.revocations(revocations(vec.as_of, d.revoked));
		}
		const first = served.values().next().value as Origin;

		const r = createWBAKeyResolver({ ca: first.trust, now: clock(vec.as_of).now });
		// Load every directory's list, in the vector's order, by resolving its prime
		// thumbprint. A keyless directory resolves nothing, yet its list still loads.
		for (const d of vec.setup.directories) {
			const origin = served.get(d.directory) as Origin;
			const key = await r.resolve(d.prime_thumbprint, origin.url);
			expect(key !== undefined, `prime ${d.directory}`).toBe(d.prime_resolves);
		}

		const reference = (c: RevMembershipCase): string => {
			if (c.directory === "") return "";
			const origin = served.get(c.directory) as Origin;
			return c.form === "bare" ? origin.host : `https://${origin.host}`;
		};
		for (const c of vec.cases) {
			// The membership answer is a boolean, never a refusal.
			expect(c.outcome, c.label).toBe(ACCEPTED);
			expect(r.revoked(c.thumbprint, reference(c)), c.label).toBe(c.expected_revoked);
		}
		// Empty keyId is never revoked (parity with the Go accessor guard).
		expect(r.revoked("", `https://${(served.get("A") as Origin).host}`)).toBe(false);
	});
});
