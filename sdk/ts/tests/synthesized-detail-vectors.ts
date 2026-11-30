// The synthesized-detail corpus (synthesized-detail-vectors.json), as the two replays read
// it: the registration pre-check's rows in process (synthesized-detail.parity.test.ts) and
// the content leg's rows against a live edge (synthesized-detail.parity.peer.test.ts).

import { expect } from "vitest";

import vectorsFile from "../../go/connect/testdata/synthesized-detail-vectors.json";
import type { ForaCallError } from "../client/index.ts";
import { REASON_FIELDS, reason } from "../src/errordetail.ts";

export interface PrecheckVector {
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

export interface EdgeRefusalVector {
	name: string;
	reason_token: string;
	domain: string;
	message: string;
	reason_field: string;
	reason_enum: string;
	peer_message: string;
}

const corpus: { registration_precheck: PrecheckVector[]; edge_refusal: EdgeRefusalVector[] } = vectorsFile;

/** The registration pre-check's rows. */
export const precheckVectors = corpus.registration_precheck;

/** The content leg's rows. */
export const edgeVectors = corpus.edge_refusal;

/** Assert the detail on `err` matches what the oracle recorded for `v`. */
export function expectsRecordedDetail(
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
	// Exactly the recorded oneof member is populated, and only it.
	expect(REASON_FIELDS.filter((f) => detail[f] != null)).toEqual([v.reason_field]);
	const got = reason(detail);
	expect(got?.field).toBe(v.reason_field);
	expect(got?.value).toBe(v.reason_enum);
	// Nothing this SDK wrote itself is attributed to a peer. Every detail in this corpus
	// is one the SDK authored, so the recorded peer_message is empty on every row; this
	// port once derived the field from whatever detail was at hand, including these.
	expect(err.peerMessage ?? "").toBe(v.peer_message);
}
