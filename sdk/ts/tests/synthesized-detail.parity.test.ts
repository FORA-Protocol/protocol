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
// tests/harness/corpus.ts.
import { describe, expect, it } from "vitest";
import type { RegistrationRequirements } from "../resolvers/index.ts";
import { compileRegistrationSchema } from "../src/regschema.ts";
import { callError, EXCHANGE_HOST, EXCHANGE_URL, HOME_URL, recordingClient } from "./harness/client.ts";
import { expectsRecordedDetail, precheckVectors } from "./harness/corpus.ts";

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
			const { client, seen, routed } = recordingClient(
				{},
				200,
				{
					endpointResolver: { resolveEndpoint: async () => EXCHANGE_URL },
					registrationRequirements: {
						resolveRegistrationRequirements: async () => requirements,
					},
				},
				HOME_URL,
			);

			const err = await callError(client.register({ exchange: EXCHANGE_HOST, registration_data: v.data }));

			expect(err.kind).toBe("malformed");
			expect([...seen, ...routed], "the pre-check refusal must never reach the wire").toEqual([]);
			expectsRecordedDetail(err, v);
			const paths = (err.detail?.registration_failure?.field_errors ?? []).map((f) => f.path ?? "");
			expect(paths).toEqual(v.field_error_paths);
		});
	}
});
