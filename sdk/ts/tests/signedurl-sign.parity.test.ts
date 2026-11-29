// sdk/ts signed-URL SIGN byte-parity against the Go oracle.
//
// Under the 3-SDKs=3-SDKs decision a TS Exchange must MINT signed delivery URLs,
// not only verify them. This suite pins the TS sign face byte-identical to the Go oracle (helpers.SignURLEd25519): the emitted URL
// STRING must equal the Go-emitted `signed_url` for the same source URL, kid,
// agent_id, exp, and signer seed.
//
// THE CONTRACT UNDER TEST: the signature covers
// `GET\n<url>` as OPAQUE URL BYTES. Neither signer nor verifier re-normalizes
// scheme/host/path — the ONLY permitted transform is deterministic query handling
// (add exp/kid/agent_id, remove sig, sort query). A face that normalizes through
// `new URL()` (WHATWG lowercases host / strips :443 / percent-escapes path) breaks it.
//
// LOAD-BEARING (why the sign vectors must come from the Go signer, and why the
// tricky ones are mandatory): a TS sign face that round-trips a raw origin URL
// through `new URL().toString()` for the canonical bytes silently diverges from
// Go on `https://CDN.Example:443/a path/doc` (Go preserves `CDN.Example:443` and
// escapes the space to `%20`; WHATWG lowercases the host, strips the :443, and
// re-escapes differently). Asserting the whole emitted STRING === the Go
// `signed_url` — over URLs that stress host case, default port, and path
// escaping — is the only assertion that catches it. A happy-ASCII vector would
// pass while the contract is broken.
import { describe, expect, it } from "vitest";
import signedUrlVectors from "../../go/helpers/testdata/signedurl-vectors.json";
import { signEd25519SignedUrl } from "../src/signurl.ts";
import { ACCEPTED, cases } from "./corpus-harness.ts";
import { importSigningKey } from "./wba-fixtures.ts";

// Each vector is produced by SignURLEd25519. For SIGN parity the vector must also
// carry the SIGNER SEED (so TS can re-sign) and the SOURCE inputs (raw URL, kid,
// agent_id, exp) so the port reconstructs the exact same signed string.
type SignedUrlVector = (typeof signedUrlVectors)[number];

// The tricky-URL vectors the corpus must carry — the cases that expose the
// host-lowercasing / port-stripping / path-escaping divergence. The suite fails when
// one is missing.
const REQUIRED_TRICKY_VECTORS = [
	"tricky_mixed_case_host",
	"tricky_explicit_default_port",
	"tricky_space_in_path",
	"tricky_percent_in_path",
];

describe("sdk/ts signed-URL sign is byte-identical to the Go oracle", () => {
	const vectors: readonly SignedUrlVector[] = signedUrlVectors;
	const accepted = cases(
		"signedurl",
		vectors.filter((x) => x.outcome === ACCEPTED),
	);

	it("vector file is non-empty", () => {
		expect(vectors.length).toBeGreaterThan(0);
	});

	it("the tricky-URL vectors that expose the normalization divergence exist", () => {
		// These vectors — mixed-case host, explicit :443, space/percent in the PATH —
		// are the cases a `new URL()`-normalizing sign face gets WRONG.
		const names = new Set(vectors.map((v) => v.name));
		for (const req of REQUIRED_TRICKY_VECTORS) {
			expect(names.has(req)).toBe(true);
		}
	});

	// POSITIVE parity: re-sign the vector's SOURCE under its signer seed and assert
	// the emitted string is byte-identical to the oracle's signed_url. Only genuine
	// (accepted, non-tampered) vectors carry a reproducible source.
	for (const { pointer, row: v } of accepted) {
		it(`${pointer}: TS-emitted signed URL equals the Go oracle string`, async () => {
			const priv = await importSigningKey(v.signer_seed_hex);
			const emitted = await signEd25519SignedUrl(
				v.source_url,
				{ kid: v.kid, agentId: v.agent_id, expUnix: v.exp_unix },
				priv,
			);
			expect(emitted).toBe(v.signed_url);
		});
	}

	// NEGATIVE (Testing Doctrine point 10): re-signing the SAME source under the
	// WRONG seed MUST NOT reproduce the genuine signed_url. Ed25519 is deterministic,
	// so a different key yields a different sig → a different string.
	for (const { pointer, row: v } of accepted) {
		it(`${pointer}: signing under a wrong seed does NOT match the oracle string`, async () => {
			const wrongSeedHex = `${"00".repeat(31)}01`;
			const wrong = await importSigningKey(wrongSeedHex);
			const emitted = await signEd25519SignedUrl(
				v.source_url,
				{ kid: v.kid, agentId: v.agent_id, expUnix: v.exp_unix },
				wrong,
			);
			expect(emitted).not.toBe(v.signed_url);
		});
	}
});
