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
// A refusal is classified by the oracle's own rule (classifyRefusal), so a face refused
// for another reason does not pass. Nothing in the SDK is mocked: the transport under test
// is the face's own default, except in a control row, which injects the harness's plain
// loopbackFetch.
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
import { loopbackFetch } from "./resolvers-harness.ts";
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

/** The resolver-default corpus's name for the check each token reports. */
const CHECKS: ReadonlyMap<string, string> = new Map([
	["scheme_refused", "refused_scheme"],
	["address_refused", "refused_address"],
]);

/** Which check refused, by the Go oracle's classifyRefusal rule: the token refusalReason
 * reads, scheme_refused for the scheme check and address_refused for the address check. */
function classify(err: unknown): string {
	if (err === undefined) return "no error";
	return CHECKS.get(refusalReason(err)) ?? `other: ${String(err)}`;
}

/** The outcome of a row whose target is the loopback origin: "reached" when a connection
 * arrived, else the refusal. A face that contains its failures resolves with "no
 * directory", and with no connection made that is all its seam reports: "not_reached". */
async function runAgainstOrigin(v: ResolverDefaultVector): Promise<string> {
	const origin = await startOrigin();
	let err: unknown;
	try {
		err = await run(v, origin.host);
	} finally {
		await origin.close();
	}
	if (origin.connections() > 0) return "reached";
	return err === undefined ? "not_reached" : classify(err);
}

describe("resolver default transports match the Go oracle", () => {
	it("replays a non-empty corpus", () => {
		expect(VECTORS.length).toBeGreaterThan(0);
	});

	for (const v of VECTORS) {
		it(v.name, async () => {
			const got = v.host !== "" ? classify(await run(v, v.host)) : await runAgainstOrigin(v);

			expect(
				got,
				`${v.name}: this SDK's default transport gave ${got}, the Go oracle ${v.outcome}. ` +
					"If the change is intended, change the oracle and check it against the License.uri SSRF " +
					"guards in proto/fora/v1/fora.proto.",
			).toBe(v.outcome);
		});
	}
});
