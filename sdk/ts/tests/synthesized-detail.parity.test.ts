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
import { describe } from "vitest";
import vectorsFile from "../../go/connect/testdata/synthesized-detail-vectors.json";
import type { ForaCallError } from "../client/index.ts";
import type { RegistrationRequirements } from "../resolvers/index.ts";
import { compileRegistrationSchema } from "../src/regschema.ts";
import { Answer } from "./harness/answers.ts";
import { callError } from "./harness/client.ts";
import { expectRecordedReason } from "./harness/corpus.ts";
import type { Peer } from "./harness/peers.ts";
import { expect, type Fixtures, test } from "./harness/test.ts";
import { viewAs } from "./harness/view.ts";

interface PrecheckVector {
	name: string;
	schema: string;
	data: Record<string, unknown>;
	domain: string;
	message: string;
	reason_field: string;
	reason_enum: string;
	field_error_paths: string[];
	peer_message: string;
}

interface EdgeRefusalVector {
	name: string;
	reason_token: string;
	domain: string;
	message: string;
	reason_field: string;
	reason_enum: string;
	peer_message: string;
}

const { registration_precheck: precheckVectors, edge_refusal: edgeVectors } = viewAs<{
	registration_precheck: PrecheckVector[];
	edge_refusal: EdgeRefusalVector[];
}>(vectorsFile);

/** Assert the detail on `err` matches what the oracle recorded for `v`. */
function expectsRecordedDetail(
	err: ForaCallError,
	v: {
		domain: string;
		message: string;
		reason_field: string;
		reason_enum: string;
		peer_message: string;
	},
): void {
	expect(err.detail).toBeDefined();
	const detail = err.detail as NonNullable<typeof err.detail>;
	expect(detail.domain ?? "").toBe(v.domain);
	expect(detail.message ?? "").toBe(v.message);
	expectRecordedReason(detail, v);
	// Nothing this SDK wrote itself is attributed to a peer. Every detail in this corpus
	// is one the SDK authored, so the recorded peer_message is empty on every row; this
	// port once derived the field from whatever detail was at hand, including these.
	expect(err.peerMessage ?? "").toBe(v.peer_message);
}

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
	/** The refusal of an edge that refuses with `token`. */
	async function refusedByTheEdge(peer: Peer, client: Fixtures["client"], token: string): Promise<ForaCallError> {
		peer.answer(Answer.json({ error: "denied", reason: token }, 403));
		return callError(client(peer).fetch(peer.urlFor("/doc")));
	}

	for (const v of edgeVectors) {
		test(v.name, async ({ peer, client }) => {
			const err = await refusedByTheEdge(peer, client, v.reason_token);

			// The raw token reaches the caller either way; only the typed reason is at
			// stake, so a row that records none must still carry the refusal.
			expect(err.reasonOf()).toBe(v.reason_token);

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
