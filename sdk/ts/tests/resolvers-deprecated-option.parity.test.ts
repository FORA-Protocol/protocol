// Replays deprecated-option-vectors.json: what each value of the deprecated scheme and
// port options is accepted or refused with.
//
// The Go oracle (sdk/go/resolvers/gen_deprecated_option_vectors_test.go) emits every row
// by driving its own face through a recording client. This replay drives the same face
// through the resolvers and client entries with the client a user supplies, which routes
// every host a row names to the peer (the `ownClient` fixture). It compares the token
// refusalReason reads from the face's error with the row's outcome, the URL the face
// requested, as the peer records it (its host and port are the request's own), with
// `dials`, and, for the two client rows, the ForaCallError kind with `call_kind`.
//
// The offer-directory fetch answers undefined for every failure of a fetch, but refuses a
// deprecated option when it is built, so its refused rows are compared by token too.
//
// A refused option dials nothing and runs no guard check, so its refusal is a plain
// RefusalError, as in Go and Python, and no SsrfBlockedError appears in its cause chain.
import { describe } from "vitest";

import vectorsFile from "../../go/resolvers/testdata/deprecated-option-vectors.json";
import { createClient, ForaCallError } from "../client/index.ts";
import type { FetchLike } from "../resolvers/fetch.ts";
import {
	createWellKnownEndpointResolver,
	createWellKnownRequirementsReader,
	SsrfBlockedError,
} from "../resolvers/index.ts";
import { PORT_REFUSED, SCHEME_REFUSED } from "../resolvers/ssrf.ts";
import { refusalReason } from "../src/refusal.ts";
import { ACCEPTED, outcomeOf } from "./harness/corpus.ts";
import { causedBy } from "./harness/origin.ts";
import type { Peer } from "./harness/peers.ts";
import { expect, test } from "./harness/test.ts";
import { type FaceOptions, HOST_FACES } from "./harness/trust-legs.ts";

interface DeprecatedOptionVector {
	name: string;
	face: string;
	option: string;
	value: string;
	target: string;
	allow: string;
	dials: string;
	call_kind: string;
	outcome: string;
}

const VECTORS = (vectorsFile as { vectors: DeprecatedOptionVector[] }).vectors;
const HOME = "https://home.example";

/** The options the row sets: the recording transport, its deprecated option, and its allow
 * overlay, where "none" rejects every host and an empty allow sets none. */
function optionsOf(v: DeprecatedOptionVector, fetch: FetchLike): FaceOptions & { fetch: FetchLike } {
	const opts = v.option === "port" ? { fetch, port: v.value } : { fetch, scheme: v.value };
	return v.allow === "none" ? { ...opts, allow: () => false } : opts;
}

/** The two client rows drive the well-known faces through the client; every other row
 * names a host face of the harness. */
const CLIENT_FACES: Record<string, (v: DeprecatedOptionVector, fetch: FetchLike) => Promise<unknown>> = {
	client_report_usage: (v, fetch) =>
		createClient(HOME, {
			endpointResolver: createWellKnownEndpointResolver(optionsOf(v, fetch)),
		}).reportUsage({ exchange: v.target }),
	client_register: (v, fetch) =>
		createClient(HOME, {
			registrationRequirements: createWellKnownRequirementsReader(optionsOf(v, fetch)),
		}).register({ exchange: v.target }),
};

/** Call the row's face with the options it sets. */
function call(v: DeprecatedOptionVector, fetch: FetchLike): Promise<unknown> {
	const clientFace = CLIENT_FACES[v.face];
	if (clientFace !== undefined) return clientFace(v, fetch);
	const hostFace = HOST_FACES[v.face];
	if (hostFace === undefined) throw new Error(`unknown face ${v.face}`);
	return hostFace(v.target, optionsOf(v, fetch));
}

/** The outcome the option rule gave: the refusal of the option when the face reports one, else
 * accepted. An accepted option goes on to read from the peer, and what that read answers (a
 * missing document, here) is a refusal of the document and not of the option. */
function optionOutcome(err: unknown): string {
	const token = refusalReason(err);
	return token === SCHEME_REFUSED || token === PORT_REFUSED ? outcomeOf(false, token) : ACCEPTED;
}

/** Run the row's face through the client a user supplies: what it rejected with, and the
 * URL of each request the peer got. */
async function run(
	v: DeprecatedOptionVector,
	peer: Peer,
	fetch: FetchLike,
): Promise<{ err: unknown; dialled: string[] }> {
	let err: unknown;
	try {
		await call(v, fetch);
	} catch (e) {
		err = e;
	}
	return { err, dialled: peer.requests.map((request) => request.url) };
}

describe("deprecated-option-vectors.json", () => {
	for (const v of VECTORS) {
		test(`deprecated-option#${v.name}`, async ({ peer, ownClient }) => {
			const { err, dialled } = await run(v, peer, ownClient(peer).fetch);
			// Read through URL, which drops a default port as the request's Host field already has.
			const wanted = v.dials === "" ? [] : [new URL(v.dials).href];
			expect(dialled, String(err)).toEqual(wanted);
			// A plaintext request would reach the TLS peer and leave no record, only a connection.
			expect(peer.connections, String(err)).toBe(wanted.length);
			expect(optionOutcome(err), String(err)).toBe(v.outcome);
			expect(
				causedBy(err, (e) => e instanceof SsrfBlockedError),
				String(err),
			).toBeUndefined();
			if (v.call_kind !== "") {
				expect(err).toBeInstanceOf(ForaCallError);
				expect((err as ForaCallError).kind).toBe(v.call_kind);
			}
		});
	}
});
