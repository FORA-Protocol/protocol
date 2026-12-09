// Replays wellknown-key-set-vectors.json: which key createWellKnownKeyResolver hands out for a
// row's kid when the JWK Set at its URL lists the row's keys, one of which has a fault (a point
// of low order, or an x of the wrong length). Each key is decided on its own, so a valid key
// beside a faulty one resolves, and a set with no usable key under kid resolves to no key,
// undefined, as an empty set does. Each row serves the set from a peer and resolves through the
// public resolver, trusting the run's test CA, and compares the key it hands out (resolved, its
// x, empty for none) and the outcome.

import corpus from "../../go/resolvers/testdata/wellknown-key-set-vectors.json";
import { createWellKnownKeyResolver } from "../resolvers/index.ts";
import { encodeBase64Url } from "../src/base64url.ts";
import { refusalReason } from "../src/refusal.ts";
import { cases, expectedOutcome, outcomeOf } from "./harness/corpus.ts";
import { JWKS_PATH, jwks } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

interface WellKnownKeySetRow {
	name: string;
	keys: Record<string, string>[];
	kid: string;
	resolved: string;
	outcome: string;
}

test.for(
	cases("wellknown-key-set", (corpus as { vectors: WellKnownKeySetRow[] }).vectors),
)("$pointer: the resolver decides each key of the set on its own", async ({ pointer, row }, { origin }) => {
	origin.jwks(jwks(row.keys));
	const resolver = createWellKnownKeyResolver(origin.urlFor(JWKS_PATH), { ca: origin.trust });
	let got: Uint8Array | undefined;
	let failure: unknown;
	try {
		got = await resolver.resolve(row.kid);
	} catch (err) {
		failure = err;
	}
	const outcome = outcomeOf(failure === undefined, refusalReason(failure));
	expect(outcome, `${pointer}: ${String(failure)}`).toBe(expectedOutcome(pointer, row.outcome));
	if (failure === undefined) expect(got ? encodeBase64Url(got) : "", pointer).toBe(row.resolved);
});
