// Replays resolver-default-vectors.json: which transport each resolver face takes when
// the caller injects none, and what that default does with each target.
//
// The Go oracle (sdk/go/resolvers/gen_resolver_default_vectors_test.go) emits every row
// by driving its own face against a real listener, so the outcomes are Go's observed
// behaviour, not a table written by hand. Each row carries the scheme and host it dials,
// and the corpus carries the license digest, so this replay keeps no copy of either. It
// drives the same face through the Node entry against the same harness:
//
//  - one loopback origin (the shared harness's startOrigin) that counts the TCP
//    connections it accepts, so a refusal before the dial is observable as zero
//    connections; a row with an empty host dials it;
//  - the row's own host for the targets that have no listener.
//
// A row's outcome is "accepted" when a connection reached the listener, or
// refused:<token> with the token of the face's refusal (outcomeOf), so a face refused for
// another reason does not pass. The offer-directory fetch answers undefined for every
// failure, so its refused row is replayed as nothing reached and nothing thrown. Nothing in
// the SDK is mocked: the transport under test is the face's own default, except in a
// control row, which injects the harness's plain loopbackFetch.
//
// The rule the rows pin is that a resolver's default follows its URL's provenance: a
// fixed, operator-chosen address takes the plain transport, a host another party named
// takes the guarded one. Changing a row obliges a check of the License.uri SSRF guards
// in proto/fora/v1/fora.proto and Licensing Terms (/protocol/licensing-terms/), which say
// what a consumer must apply before it fetches a URL another party named.
import { describe, expect, it } from "vitest";

import vectorsFile from "../../go/resolvers/testdata/resolver-default-vectors.json";
import type { FetchLike } from "../resolvers/fetch.ts";
import {
	createWBAKeyResolver,
	createWellKnownKeyResolver,
	readLicenseDocument,
	readRevocationList,
} from "../resolvers/index.ts";
import { refusalReason } from "../src/refusal.ts";
import { startOrigin } from "./loopback-origin.ts";
import { HOST_FACES } from "./resolver-faces.ts";
import { loopbackFetch, outcomeOf } from "./resolvers-harness.ts";
import { isolateSsrfEnv } from "./ssrf-env.ts";

interface ResolverDefaultVector {
	name: string;
	face: string;
	target: string;
	scheme: string;
	/** The address dialled; empty for the loopback listener. */
	host: string;
	/** "default" runs the face's own transport; "plain" injects the harness's plain one. */
	transport: string;
	outcome: string;
}

const CORPUS = vectorsFile as { license_digest: string; resolver_defaults: ResolverDefaultVector[] };
const VECTORS = CORPUS.resolver_defaults;

isolateSsrfEnv();

/** The faces that read a URL given whole, called on `base`, which is scheme://host, as a
 * caller injecting nothing. The faces that build their URL from a host are the harness's
 * HOST_FACES; they read over https and are not given the scheme, which is
 * deprecated-option-vectors.json's subject. */
const URL_FACES: Record<string, (base: string) => Promise<unknown>> = {
	wellknown_key_resolver: (base) => createWellKnownKeyResolver(`${base}/.well-known/fora.json`).resolve("ex.v1"),
	revocation_list_reader: (base) => readRevocationList(`${base}/revocation`),
	license_document_reader: (base) => readLicenseDocument({ uri: `${base}/license`, uri_digest: CORPUS.license_digest }),
	wba_key_resolver: (base) => createWBAKeyResolver().resolve("ex.v1", base),
};

/** Run one face against `scheme://host` as a caller would: with its own default transport,
 * or with `fetch` injected. Only a host face takes an injected transport here. */
function exercise(face: string, scheme: string, host: string, fetch: FetchLike | undefined): Promise<unknown> {
	const hostFace = HOST_FACES[face];
	if (hostFace !== undefined) return hostFace(host, fetch === undefined ? {} : { fetch });
	const urlFace = URL_FACES[face];
	if (urlFace === undefined) throw new Error(`unknown face ${face}`);
	if (fetch !== undefined) throw new Error(`${face} takes no injected transport in this replay`);
	return urlFace(`${scheme}://${host}`);
}

/** The error a face rejected with, or undefined when it resolved. */
async function run(v: ResolverDefaultVector, host: string): Promise<unknown> {
	try {
		await exercise(v.face, v.scheme, host, v.transport === "plain" ? loopbackFetch : undefined);
		return undefined;
	} catch (err) {
		return err;
	}
}

/** The face that answers undefined for every failure, so its refusal cannot be read here. */
const CONTAINS_FAILURES = "offer_directory_fetch";

/** The outcome of a row that reached no listener: refused:<token> with the token of the
 * face's refusal, or, when there is none, a description that matches no outcome. */
function refusalOutcome(err: unknown): string {
	return refusalReason(err) === "" ? `not reached, refused with no token: ${String(err)}` : outcomeOf(err);
}

/** Run the row, against the loopback origin when it names no host: whether a connection
 * reached the origin, and what the face rejected with. */
async function runRow(v: ResolverDefaultVector): Promise<{ reached: boolean; err: unknown }> {
	if (v.host !== "") return { reached: false, err: await run(v, v.host) };
	const origin = await startOrigin();
	let err: unknown;
	try {
		err = await run(v, origin.host);
	} finally {
		await origin.close();
	}
	return { reached: origin.connections() > 0, err };
}

describe("resolver default transports match the Go oracle", () => {
	it("replays a non-empty corpus", () => {
		expect(VECTORS.length).toBeGreaterThan(0);
	});

	for (const v of VECTORS) {
		it(v.name, async () => {
			const { reached, err } = await runRow(v);
			if (v.face === CONTAINS_FAILURES && v.outcome !== "accepted") {
				// The fetch answers undefined for every failure: with no connection made and
				// nothing thrown, that is all its seam reports.
				expect(reached, `${v.name}: a refused fetch reached the listener`).toBe(false);
				expect(err, `${v.name}: the fetch threw`).toBeUndefined();
				return;
			}
			const got = reached ? "accepted" : refusalOutcome(err);

			expect(
				got,
				`${v.name}: this SDK's default transport gave ${got}, the Go oracle ${v.outcome}. ` +
					"If the change is intended, change the oracle and check it against the License.uri SSRF " +
					"guards in proto/fora/v1/fora.proto.",
			).toBe(v.outcome);
		});
	}
});
