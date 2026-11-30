// Replays deprecated-option-vectors.json: what each value of the deprecated scheme and
// port options is accepted or refused with.
//
// The Go oracle (sdk/go/resolvers/gen_deprecated_option_vectors_test.go) emits every row
// by driving its own face through a recording client. This replay drives the same face
// through the resolvers and client entries with the harness's recordingFetch, and compares
// the token refusalReason reads from the face's error with the row's outcome, the URL the face
// requested with `dials`, and, for the two client rows, the ForaCallError kind with
// `call_kind`.
//
// The offer-directory fetch answers undefined for every failure, so a refusal cannot be
// read through it: its refused rows are replayed as undefined with nothing dialled.
//
// A refused option dials nothing and runs no guard check, so its refusal is a plain
// RefusalError, as in Go and Python, and no SsrfBlockedError appears in its cause chain.
import { describe, expect, it } from "vitest";

import vectorsFile from "../../go/resolvers/testdata/deprecated-option-vectors.json";
import { createClient, ForaCallError } from "../client/index.ts";
import type { FetchLike } from "../resolvers/fetch.ts";
import {
	createWellKnownEndpointResolver,
	createWellKnownRequirementsReader,
	SsrfBlockedError,
} from "../resolvers/index.ts";
import { refusalReason } from "../src/refusal.ts";
import { recordingFetch, urlsOf } from "./recorders.ts";
import { type FaceOptions, HOST_FACES } from "./resolver-faces.ts";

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

/** Run the row's face through a recording transport: what it resolved with, what it
 * rejected with, and what it dialled. */
async function run(v: DeprecatedOptionVector): Promise<{ result: unknown; err: unknown; dialled: string[] }> {
	const { fetch, calls } = recordingFetch();
	try {
		return { result: await call(v, fetch), err: undefined, dialled: urlsOf(calls) };
	} catch (err) {
		return { result: undefined, err, dialled: urlsOf(calls) };
	}
}

/** The option check's verdict as a row records it: the token of the refusal in the error's
 * cause chain, or accepted when there is none. */
function outcomeOf(err: unknown): string {
	const reason = refusalReason(err);
	return reason === "" ? "accepted" : `refused:${reason}`;
}

/** Report whether an SsrfBlockedError, a guard refusal, is in `err`'s cause chain. */
function hasGuardRefusal(err: unknown): boolean {
	for (let cur = err; cur instanceof Error; cur = cur.cause) {
		if (cur instanceof SsrfBlockedError) return true;
	}
	return false;
}

describe("deprecated-option-vectors.json", () => {
	for (const v of VECTORS) {
		it(`deprecated-option#${v.name}`, async () => {
			const { result, err, dialled } = await run(v);
			expect(dialled, String(err)).toEqual(v.dials === "" ? [] : [v.dials]);
			if (v.face === "offer_directory_fetch") {
				if (v.outcome !== "accepted") expect(result).toBeUndefined();
				return;
			}
			expect(outcomeOf(err), String(err)).toBe(v.outcome);
			expect(hasGuardRefusal(err), String(err)).toBe(false);
			if (v.call_kind !== "") {
				expect(err).toBeInstanceOf(ForaCallError);
				expect((err as ForaCallError).kind).toBe(v.call_kind);
			}
		});
	}
});
