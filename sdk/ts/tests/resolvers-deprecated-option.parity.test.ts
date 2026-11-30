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
import { describe, expect, it } from "vitest";

import vectorsFile from "../../go/resolvers/testdata/deprecated-option-vectors.json";
import { createClient, ForaCallError } from "../client/index.ts";
import type { FetchLike } from "../resolvers/fetch.ts";
import {
	createWBAOfferDirectoryFetch,
	createWellKnownEndpointResolver,
	createWellKnownRequirementsReader,
	readManifest,
	readWBADirectory,
} from "../resolvers/index.ts";
import { refusalReason } from "../src/refusal.ts";
import { recordingFetch, urlsOf } from "./recorders.ts";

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

/** The row's option as the field the face's options take. */
function option(v: DeprecatedOptionVector): { scheme?: string; port?: string } {
	return v.option === "port" ? { port: v.value } : { scheme: v.value };
}

/** The row's option and allow overlay as the fields a well-known face's options take:
 * allow "none" rejects every host, and an empty allow sets no overlay. */
function wellKnown(v: DeprecatedOptionVector): { scheme?: string; allow?: (host: string) => boolean } {
	return v.allow === "none" ? { ...option(v), allow: () => false } : option(v);
}

const FACES: Record<string, (v: DeprecatedOptionVector, fetch: FetchLike) => Promise<unknown>> = {
	manifest_reader: (v, fetch) => readManifest(v.target, { fetch, ...option(v) }),
	wba_directory_reader: (v, fetch) => readWBADirectory(v.target, { fetch, ...option(v) }),
	wellknown_endpoint_resolver: (v, fetch) =>
		createWellKnownEndpointResolver({ fetch, ...wellKnown(v) }).resolveEndpoint(v.target),
	registration_requirements_reader: (v, fetch) =>
		createWellKnownRequirementsReader({ fetch, ...wellKnown(v) }).resolveRegistrationRequirements(v.target),
	offer_directory_fetch: (v, fetch) => createWBAOfferDirectoryFetch({ fetch, ...option(v) })(v.target),
	client_report_usage: (v, fetch) =>
		createClient(HOME, {
			endpointResolver: createWellKnownEndpointResolver({ fetch, ...wellKnown(v) }),
		}).reportUsage({ exchange: v.target }),
	client_register: (v, fetch) =>
		createClient(HOME, {
			registrationRequirements: createWellKnownRequirementsReader({ fetch, ...wellKnown(v) }),
		}).register({ exchange: v.target }),
};

/** Run the row's face through a recording transport: what it resolved with, what it
 * rejected with, and what it dialled. */
async function run(v: DeprecatedOptionVector): Promise<{ result: unknown; err: unknown; dialled: string[] }> {
	const face = FACES[v.face];
	if (face === undefined) throw new Error(`unknown face ${v.face}`);
	const { fetch, calls } = recordingFetch();
	try {
		return { result: await face(v, fetch), err: undefined, dialled: urlsOf(calls) };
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
			if (v.call_kind !== "") {
				expect(err).toBeInstanceOf(ForaCallError);
				expect((err as ForaCallError).kind).toBe(v.call_kind);
			}
		});
	}
});
