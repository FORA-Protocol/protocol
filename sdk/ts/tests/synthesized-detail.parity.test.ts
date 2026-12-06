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
// The content leg's rows are replayed in the second block, against a peer that plays the
// edge; the rows and the check both blocks apply are in tests/harness/corpus.ts.
import { describe } from "vitest";
import { ForaCallError } from "../client/index.ts";
import type { RegistrationRequirements } from "../resolvers/index.ts";
import { compileRegistrationSchema } from "../src/regschema.ts";
import { Answer } from "./harness/answers.ts";
import { callError } from "./harness/client.ts";
import { edgeVectors, expectsRecordedDetail, precheckVectors, rowRefusal } from "./harness/corpus.ts";
import { fetchFails } from "./harness/peernet.ts";
import { expect, test } from "./harness/test.ts";

describe("the registration pre-check's synthesized detail", () => {
	for (const v of precheckVectors) {
		test(v.name, async ({ peer, client }) => {
			const { schema, verdict } = compileRegistrationSchema(v.schema);
			expect(verdict, "the row's own schema does not compile").toBe("accepted");
			const requirements: RegistrationRequirements = {
				termsDigest: undefined,
				schema,
				verdict,
			};
			const account = client(peer, {
				endpointResolver: { resolveEndpoint: async () => peer.url },
				registrationRequirements: {
					resolveRegistrationRequirements: async () => requirements,
				},
			});

			const err = await callError(account.register({ exchange: peer.host, registration_data: v.data }));

			expect(err.kind).toBe("malformed");
			expect(peer.requests, "the pre-check refusal must never reach the wire").toEqual([]);
			expectsRecordedDetail(err, v);
			const paths = (err.detail?.registration_failure?.field_errors ?? []).map((f) => f.path ?? "");
			expect(paths).toEqual(v.field_error_paths);
		});
	}
});

describe("the content leg's synthesized detail", () => {
	for (const v of edgeVectors) {
		test(v.name, async ({ peer, client }) => {
			const err = await fetchFails(peer, client, Answer.json({ error: "denied", reason: v.reason_token }, 403));

			expect(err).toBeInstanceOf(ForaCallError);
			// The raw token reaches the caller either way; only the typed reason is at
			// stake, so a row that records none must still carry the refusal.
			expect(err.reasonOf()).toBe(v.reason_token);
			expect(rowRefusal(v.outcome)).toBe(v.reason_token);

			if (v.reason_field === "") {
				// The protocol records no reason for this token, or records two and so
				// cannot say which check ran. Promoting one would attribute a failure the
				// wire never attributed.
				expect(err.detail).toBeUndefined();
				return;
			}
			expectsRecordedDetail(err, v);
		});
	}
});
