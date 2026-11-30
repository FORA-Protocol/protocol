// The details this SDK BUILDS rather than receives, replayed against the Go oracle.
//
// Decoding a peer's ErrorDetail is already pinned elsewhere. These two are different:
// nothing on the wire says what they should contain, so the domain, the sentence and the
// typed reason are AUTHORED — three times, in three languages, from three copies of one
// decision. That is the shape that drifts silently, and it had: this port derived each
// edge reason's enum name by uppercasing the token, which is right for two of the eleven
// tokens the protocol records and wrong for the rest.
//
// Field errors are compared by PATH and never by text. The constraint prose comes from a
// different validator library in each language and the contract calls it
// non-authoritative, so pinning it here would pin an accident.
//
// The content leg's rows need a live edge, so they are replayed in
// synthesized-detail.parity.peer.test.ts; the rows and the check both replays apply are in
// tests/synthesized-detail-vectors.ts.
import { describe, expect, it } from "vitest";
import type { UnaryRequest, UnarySend } from "../client/index.ts";
import { createClient, ForaCallError } from "../client/index.ts";
import type { RegistrationRequirements } from "../resolvers/index.ts";
import { compileRegistrationSchema } from "../src/regschema.ts";
import { expectsRecordedDetail, precheckVectors } from "./synthesized-detail-vectors.ts";

const ENDPOINT = "https://exchange.test";

function noSend(): UnarySend {
	return async (_req: UnaryRequest) => {
		throw new Error("the pre-check refusal must never reach the wire");
	};
}

describe("the registration pre-check's synthesized detail", () => {
	for (const v of precheckVectors) {
		it(v.name, async () => {
			const { schema, verdict } = compileRegistrationSchema(v.schema);
			expect(verdict, "the row's own schema does not compile").toBe("accepted");
			const requirements: RegistrationRequirements = {
				termsDigest: undefined,
				schema,
				verdict,
			};
			const client = createClient("https://home.invalid", {
				endpointResolver: { resolveEndpoint: async () => ENDPOINT },
				send: noSend(),
				guardedSend: noSend(),
				registrationRequirements: {
					resolveRegistrationRequirements: async () => requirements,
				},
			});

			const err = (await client
				.register({ exchange: "exchange.test", registration_data: v.data })
				.catch((e: unknown) => e)) as ForaCallError;

			expect(err).toBeInstanceOf(ForaCallError);
			expect(err.kind).toBe("malformed");
			expectsRecordedDetail(err, v);
			const paths = (err.detail?.registration_failure?.field_errors ?? []).map((f) => f.path ?? "");
			expect(paths).toEqual(v.field_error_paths);
		});
	}
});
