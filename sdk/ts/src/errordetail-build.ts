// Building an ErrorDetail: the reasons each message carries, and a builder for each (see errordetail.ts).

import type { z } from "zod";
import {
	type CatalogRejectionReasonSchema,
	type DenialReasonSchema,
	type DisputeFailureReasonSchema,
	type DomainVerificationFailureReasonSchema,
	ErrorDetailSchema,
	type RegistrationFailureReasonSchema,
	type RequestAuthFailureReasonSchema,
	type RetrievalAuthFailureReasonSchema,
	type UsageReportRejectionReasonSchema,
} from "../../../gen/ts/wire/schemas.ts";

export type ErrorDetail = z.infer<typeof ErrorDetailSchema>;

/** The fully-qualified proto name Connect stamps on an ErrorDetail transport detail. */
export const ERROR_DETAIL_TYPE = "fora.v1.ErrorDetail";

/**
 * The ErrorDetail `reason` oneof members, in proto field-number order (the same
 * order the Go helpers.Reason accessor walks). Exactly one is populated when a
 * typed reason is present; all are absent for a generic transport-class failure.
 */
export const REASON_FIELDS = [
	"transaction_denial",
	"catalog_rejection",
	"registration_failure",
	"dispute_failure",
	"domain_verification_failure",
	"retrieval_auth_failure",
	"usage_report_rejection",
	"request_auth_failure",
] as const;

export type ReasonField = (typeof REASON_FIELDS)[number];

/** The extracted typed reason: which oneof family fired, and its enum NAME. */
export interface TypedReason {
	field: ReasonField;
	value: string;
}

/**
 * Return the active typed reason (oneof family + enum NAME), or null when no reason
 * is set. Mirrors the Go helpers.Reason accessor so callers branch on the family +
 * value, never on the human message string.
 */
export function reason(detail: ErrorDetail): TypedReason | null {
	const record = detail as Record<string, { reason?: string } | undefined>;
	for (const field of REASON_FIELDS) {
		const block = record[field];
		if (block != null && block.reason != null) {
			return { field, value: block.reason };
		}
	}
	return null;
}

/** ExecuteTransaction denial reason (the DenialReason enum NAME set). */
export type DenialReason = z.infer<typeof DenialReasonSchema>;

/** Signed-URL / proof-of-possession failure reason. */
export type RetrievalAuthFailureReason = z.infer<typeof RetrievalAuthFailureReasonSchema>;

/** CatalogService rejection reason. */
export type CatalogRejectionReason = z.infer<typeof CatalogRejectionReasonSchema>;

/** Agent/provider registration failure reason. */
export type RegistrationFailureReason = z.infer<typeof RegistrationFailureReasonSchema>;

/** DisputeTransaction filing failure reason. */
export type DisputeFailureReason = z.infer<typeof DisputeFailureReasonSchema>;

/** Domain-verification failure reason. */
export type DomainVerificationFailureReason = z.infer<typeof DomainVerificationFailureReasonSchema>;

/** ReportUsage rejection reason. */
export type UsageReportRejectionReason = z.infer<typeof UsageReportRejectionReasonSchema>;

/** RPC request-signature (RFC 9421) failure reason. */
export type RequestAuthFailureReason = z.infer<typeof RequestAuthFailureReasonSchema>;

/**
 * Build an ErrorDetail carrying a typed DenialReason (ExecuteTransaction denial).
 * TS peer of Go `helpers.TransactionDenialDetail`. Sets only the `transaction_denial`
 * reason block; the message's extra sub-fields (offer_id, restriction_mismatches) and
 * metadata are omitted — mutate the returned object post-construction if needed.
 */
export function transactionDenialDetail(domain: string, message: string, reason: DenialReason): ErrorDetail {
	return ErrorDetailSchema.parse({
		domain,
		message,
		transaction_denial: { reason },
	});
}

/**
 * Build an ErrorDetail carrying a typed RetrievalAuthFailureReason.
 * TS peer of Go `helpers.RetrievalAuthFailureDetail` (signed-URL / proof-of-possession
 * check failed).
 */
export function retrievalAuthFailureDetail(
	domain: string,
	message: string,
	reason: RetrievalAuthFailureReason,
): ErrorDetail {
	return ErrorDetailSchema.parse({
		domain,
		message,
		retrieval_auth_failure: { reason },
	});
}

/**
 * Build an ErrorDetail carrying a typed CatalogRejectionReason.
 * TS peer of Go `helpers.CatalogRejectionDetail`. Sets only the `catalog_rejection`
 * reason block; `rejected_paths` is omitted.
 */
export function catalogRejectionDetail(domain: string, message: string, reason: CatalogRejectionReason): ErrorDetail {
	return ErrorDetailSchema.parse({
		domain,
		message,
		catalog_rejection: { reason },
	});
}

/** One offending `registration_data` member on a schema-enforcement refusal. */
export type RegistrationFieldError = {
	/** RFC 6901 JSON Pointer relative to `registration_data`; "" is the whole object. */
	path: string;
	/** Non-authoritative description of what failed; states the constraint, never the value. */
	error: string;
};

/**
 * Build an ErrorDetail carrying a typed RegistrationFailureReason.
 * TS peer of Go `helpers.RegistrationFailureDetail` (agent/provider registration
 * refused).
 *
 * `fieldErrors` carries the offending `registration_data` members when the reason
 * is `REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA`. It is optional
 * rather than positional so the six reasons that carry no per-member detail keep
 * the three-argument call, matching Go's variadic. Passing it with any other
 * reason is a caller error — the field's contract says the list is empty then.
 */
export function registrationFailureDetail(
	domain: string,
	message: string,
	reason: RegistrationFailureReason,
	fieldErrors?: readonly RegistrationFieldError[],
): ErrorDetail {
	const detail = ErrorDetailSchema.parse({
		domain,
		message,
		registration_failure: {
			reason,
			...(fieldErrors?.length ? { field_errors: [...fieldErrors] } : {}),
		},
	});
	// An empty path is "the whole object", and canonical proto-JSON omits an empty
	// scalar — so the wire form of a root-pointer entry carries no `path` key at
	// all. The generated Zod schema declares `.default("")`, which materializes the
	// member on parse, so it is dropped back off here. This is the exact inverse of
	// the read side normalizing an absent path to "".
	const rf = (detail as { registration_failure?: { field_errors?: { path?: string }[] } }).registration_failure;
	for (const fe of rf?.field_errors ?? []) {
		if (fe.path === "") delete fe.path;
	}
	return detail;
}

/**
 * Build an ErrorDetail carrying a typed DisputeFailureReason.
 * TS peer of Go `helpers.DisputeFailureDetail` (DisputeTransaction filing refused).
 */
export function disputeFailureDetail(domain: string, message: string, reason: DisputeFailureReason): ErrorDetail {
	return ErrorDetailSchema.parse({
		domain,
		message,
		dispute_failure: { reason },
	});
}

/**
 * Build an ErrorDetail carrying a typed DomainVerificationFailureReason.
 * TS peer of Go `helpers.DomainVerificationFailureDetail` (domain verification failed).
 */
export function domainVerificationFailureDetail(
	domain: string,
	message: string,
	reason: DomainVerificationFailureReason,
): ErrorDetail {
	return ErrorDetailSchema.parse({
		domain,
		message,
		domain_verification_failure: { reason },
	});
}

/**
 * Build an ErrorDetail carrying a typed UsageReportRejectionReason.
 * TS peer of Go `helpers.UsageReportRejectionDetail` (ReportUsage filing rejected).
 */
export function usageReportRejectionDetail(
	domain: string,
	message: string,
	reason: UsageReportRejectionReason,
): ErrorDetail {
	return ErrorDetailSchema.parse({
		domain,
		message,
		usage_report_rejection: { reason },
	});
}

/**
 * Build an ErrorDetail carrying a typed RequestAuthFailureReason.
 * TS peer of Go `helpers.RequestAuthFailureDetail` (the RFC 9421 HTTP message
 * signature on an RPC request failed verification).
 */
export function requestAuthFailureDetail(
	domain: string,
	message: string,
	reason: RequestAuthFailureReason,
): ErrorDetail {
	return ErrorDetailSchema.parse({
		domain,
		message,
		request_auth_failure: { reason },
	});
}
