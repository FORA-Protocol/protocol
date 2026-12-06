// Replays resolver-default-vectors.json: which transport each resolver face takes when
// the caller injects none, and what that default does with each target.
//
// The Go oracle (sdk/go/resolvers/gen_resolver_default_vectors_test.go) emits every row
// by driving its own face against a real listener, so the outcomes are Go's observed
// behaviour, not a table written by hand. Each row carries the scheme it dials, and the
// corpus carries the license digest, so this replay keeps no copy of either. It drives the
// same face through the Node entry, against the harness's two targets:
//
//  - the `peer`, on a public address the guard passes, which counts the TCP connections it
//    accepts, so a refusal before the dial is observable as zero connections. A row that
//    expects a connection ("reached"), or a refusal of the scheme, runs against it;
//  - the `blocked` target, a loopback listener the guard refuses, for a row whose outcome
//    is a refusal of the address. The fixture fails the test if a connection arrives.
//
// The rows name their own host when they dial an address the guard refuses ("10.0.0.5:9",
// "169.254.169.254:9"); no listener is there, and the address check refuses before any dial. The
// key resolver's default is the plain transport, so its rows are reached.
//
// A row's outcome is "accepted" when a connection reached the listener, or
// refused:<token> with the token of the face's refusal (refusalOutcome), so a face refused
// for another reason does not pass. The offer-directory fetch answers undefined for every
// failure, so its refused row is replayed as nothing reached and nothing thrown (ADR-002
// rule 4). Nothing in the SDK is mocked: the transport under test is the face's own
// default, except in the control row, which injects the transport of `ownClient`, a client
// a user supplies.
//
// The rule the rows pin is that a resolver's default follows its URL's provenance: a
// fixed, operator-chosen address takes the plain transport, a host another party named
// takes the guarded one. Changing a row obliges a check of the License.uri SSRF guards
// in proto/fora/v1/fora.proto and Licensing Terms (/protocol/licensing-terms/), which say
// what a consumer must apply before it fetches a URL another party named.
import { describe } from "vitest";
import vectorsFile from "../../go/resolvers/testdata/resolver-default-vectors.json";
import type { FetchLike } from "../resolvers/fetch.ts";
import {
	createWBAKeyResolver,
	createWellKnownKeyResolver,
	readLicenseDocument,
	readRevocationList,
} from "../resolvers/index.ts";
import { refusalReason } from "../src/refusal.ts";
import { rejection } from "./harness/client.ts";
import { ACCEPTED, expectedOutcome, refusalOutcome, rows } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";
import { HOST_FACES } from "./harness/trust-legs.ts";

interface ResolverDefaultVector {
	name: string;
	face: string;
	target: string;
	scheme: string;
	/** The address the Go oracle dialled, empty for its loopback listener. This replay dials its own targets. */
	host: string;
	/** "default" runs the face's own transport; "plain" injects the transport of a client the user supplies. */
	transport: string;
	outcome: string;
}

const CORPUS = vectorsFile as { license_digest: string; resolver_defaults: ResolverDefaultVector[] };
const VECTORS = CORPUS.resolver_defaults;

/** The faces that read a URL given whole, called on `base`, which is scheme://host, with the
 * `fetch` a row injects (undefined for the face's own default transport). The faces that
 * build their URL from a host are the harness's HOST_FACES; they read over https. */
const URL_FACES: Record<string, (base: string, fetch: FetchLike | undefined) => Promise<unknown>> = {
	wellknown_key_resolver: (base, fetch) =>
		createWellKnownKeyResolver(`${base}/.well-known/fora.json`, fetch === undefined ? {} : { fetch }).resolve("ex.v1"),
	revocation_list_reader: (base, fetch) =>
		readRevocationList(`${base}/revocation`, fetch === undefined ? {} : { fetch }),
	license_document_reader: (base, fetch) =>
		readLicenseDocument(
			{ uri: `${base}/license`, uri_digest: CORPUS.license_digest },
			fetch === undefined ? {} : { fetch },
		),
	wba_key_resolver: (base, fetch) =>
		createWBAKeyResolver(fetch === undefined ? {} : { fetch }).resolve("ex.v1", base),
};

/** Run one face against `scheme://host` as a caller would: with its own default transport,
 * or with `fetch` injected. */
function exercise(face: string, scheme: string, host: string, fetch: FetchLike | undefined): Promise<unknown> {
	const hostFace = HOST_FACES[face];
	if (hostFace !== undefined) return hostFace(host, fetch === undefined ? {} : { fetch });
	const urlFace = URL_FACES[face];
	if (urlFace === undefined) throw new Error(`unknown face ${face}`);
	return urlFace(`${scheme}://${host}`, fetch);
}

/** Whether the row's target is this run's loopback address: a default that refuses the address is
 * sent to the `blocked` target, which must see no connection. */
const dialsBlocked = (v: ResolverDefaultVector): boolean =>
	v.transport === "default" &&
	v.host === "" &&
	v.target === "loopback_https" &&
	v.outcome === "refused:address_refused";

/** The face that answers undefined for every failure, so its refusal cannot be read here
 * (ADR-002 rule 4). */
const CONTAINS_FAILURES = "offer_directory_fetch";

/** The outcome of a row that reached no listener: refused:<token> with the token of the
 * face's refusal, or, when there is none, a description that matches no outcome. */
function unreachedOutcome(err: unknown): string {
	return refusalReason(err) === "" ? `not reached, refused with no token: ${String(err)}` : refusalOutcome(err);
}

/** The outcome the row's run came to: "accepted" when a connection reached the listener, else
 * the refusal. The face that contains its failures reports nothing for a refusal, so its
 * refused row is checked as nothing reached and nothing thrown, and stands for `want`. */
function observedOutcome(v: ResolverDefaultVector, want: string, reached: boolean, err: unknown): string {
	if (v.face === CONTAINS_FAILURES && want !== ACCEPTED) {
		expect(reached, `${v.name}: a refused fetch reached the listener`).toBe(false);
		expect(err, `${v.name}: the fetch threw`).toBeUndefined();
		return want;
	}
	return reached ? ACCEPTED : unreachedOutcome(err);
}

describe("resolver default transports match the Go oracle", () => {
	test("replays a non-empty corpus", () => {
		expect(VECTORS.length).toBeGreaterThan(0);
	});

	for (const { pointer, row: v } of rows<ResolverDefaultVector>("resolver-default")) {
		test(pointer, async ({ peer, blocked, ownClient }) => {
			const target = dialsBlocked(v) ? blocked : peer;
			const host = v.host === "" ? target.host : v.host;
			const fetch = v.transport === "plain" ? ownClient(peer).fetch : undefined;
			const err = await rejection(exercise(v.face, v.scheme, host, fetch));
			const want = expectedOutcome(pointer, v.outcome);
			const got = observedOutcome(v, want, v.host === "" && target.connections > 0, err);

			expect(
				got,
				`${pointer}: this SDK's default transport gave ${got}, expected ${want} (the Go oracle ${v.outcome}). ` +
					"If the change is intended, change the oracle and check it against the License.uri SSRF " +
					"guards in proto/fora/v1/fora.proto.",
			).toBe(want);
		});
	}
});
