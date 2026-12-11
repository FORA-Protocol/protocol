// The wire tables of the ErrorDetail messages: their fields and their enums (see errordetail-wire.ts).

/** One field of a message, in the shape the shared corpus records it. */
export interface WireField {
	name: string;
	number: number;
	kind: string;
	type?: string;
	repeated?: boolean;
	map_key?: string;
	map_value?: string;
}

const reasonEnum = (number: number, name: string, type: string): WireField => ({
	name,
	number,
	kind: "enum",
	type,
});

/** The ErrorDetail subtree's messages, keyed by fully-qualified name. */
export const ERROR_DETAIL_WIRE_MESSAGES: Readonly<Record<string, readonly WireField[]>> = {
	"fora.v1.CatalogRejection": [
		reasonEnum(1, "reason", "fora.v1.CatalogRejectionReason"),
		{ name: "rejected_paths", number: 2, kind: "string", repeated: true },
	],
	"fora.v1.DisputeFailure": [reasonEnum(1, "reason", "fora.v1.DisputeFailureReason")],
	"fora.v1.DomainVerificationFailure": [reasonEnum(1, "reason", "fora.v1.DomainVerificationFailureReason")],
	"fora.v1.ErrorDetail": [
		{ name: "message", number: 1, kind: "string" },
		{ name: "domain", number: 2, kind: "string" },
		{ name: "metadata", number: 3, kind: "map", map_key: "string", map_value: "string" },
		{ name: "transaction_denial", number: 10, kind: "message", type: "fora.v1.TransactionDenial" },
		{ name: "catalog_rejection", number: 11, kind: "message", type: "fora.v1.CatalogRejection" },
		{ name: "registration_failure", number: 12, kind: "message", type: "fora.v1.RegistrationFailure" },
		{ name: "dispute_failure", number: 13, kind: "message", type: "fora.v1.DisputeFailure" },
		{
			name: "domain_verification_failure",
			number: 14,
			kind: "message",
			type: "fora.v1.DomainVerificationFailure",
		},
		{ name: "retrieval_auth_failure", number: 15, kind: "message", type: "fora.v1.RetrievalAuthFailure" },
		{ name: "usage_report_rejection", number: 16, kind: "message", type: "fora.v1.UsageReportRejection" },
		{ name: "request_auth_failure", number: 17, kind: "message", type: "fora.v1.RequestAuthFailure" },
	],
	"fora.v1.RegistrationFailure": [
		reasonEnum(1, "reason", "fora.v1.RegistrationFailureReason"),
		{
			name: "field_errors",
			number: 2,
			kind: "message",
			type: "fora.v1.RegistrationFieldError",
			repeated: true,
		},
	],
	"fora.v1.RegistrationFieldError": [
		{ name: "path", number: 1, kind: "string" },
		{ name: "error", number: 2, kind: "string" },
	],
	"fora.v1.RequestAuthFailure": [reasonEnum(1, "reason", "fora.v1.RequestAuthFailureReason")],
	"fora.v1.RetrievalAuthFailure": [reasonEnum(1, "reason", "fora.v1.RetrievalAuthFailureReason")],
	"fora.v1.TransactionDenial": [
		reasonEnum(1, "reason", "fora.v1.DenialReason"),
		{
			name: "restriction_mismatches",
			number: 2,
			kind: "enum",
			type: "fora.v1.RestrictionKind",
			repeated: true,
		},
		{ name: "offer_id", number: 3, kind: "string" },
		{ name: "exchange", number: 4, kind: "string" },
	],
	"fora.v1.UsageReportRejection": [reasonEnum(1, "reason", "fora.v1.UsageReportRejectionReason")],
};

/** Value names from 0, in number order: the tables are contiguous from zero. */
function enumOf(names: readonly string[]): Record<string, string> {
	const out: Record<string, string> = {};
	names.forEach((name, i) => {
		out[String(i)] = name;
	});
	return out;
}

const prefixed = (prefix: string, names: readonly string[]) => enumOf(names.map((n) => `${prefix}_${n}`));

/** The ErrorDetail subtree's enums: number (as a decimal string) to value name. */
export const ERROR_DETAIL_WIRE_ENUMS: Readonly<Record<string, Readonly<Record<string, string>>>> = {
	"fora.v1.CatalogRejectionReason": prefixed("CATALOG_REJECTION_REASON", [
		"UNSPECIFIED",
		"NOT_CATALOG_CONTRIBUTOR",
		"TENANT_MISMATCH",
		"DOMAIN_NOT_VERIFIED",
		"SIGNATURE_INVALID",
		"MALFORMED_ENTRY",
		"UNKNOWN_VOCAB_TOKEN",
		"QUOTA_EXCEEDED",
		"TERMS_LIMIT_EXCEEDED",
		"URI_UNAVAILABLE",
		"UNKNOWN_CRITICAL_EXTENSION",
		"EXCHANGE_NOT_LISTED",
	]),
	"fora.v1.DenialReason": prefixed("DENIAL_REASON", [
		"UNSPECIFIED",
		"ACCOUNT_INACTIVE",
		"INSUFFICIENT_BALANCE",
		"RATE_LIMITED",
		"CONTENT_UNAVAILABLE",
		"RESTRICTION_NOT_SATISFIED",
		"REPORTING_OVERDUE",
		"OFFER_EXPIRED",
		"SIGNATURE_INVALID",
		"QUOTA_EXCEEDED",
		"DELEGATION_INVALID",
		"SCOPE_INSUFFICIENT",
		"ENTITLEMENT_MISSING",
		"ENTITLEMENT_MALFORMED",
		"ENTITLEMENT_EXPIRED",
		"ENTITLEMENT_WRONG_BUYER",
		"SUBSCRIPTION_LAPSED",
		"ENTITLEMENT_NOT_GRANTED",
		"ACCOUNT_NOT_REGISTERED",
		"RELAY_NOT_ACCEPTED",
		"UNKNOWN_CRITICAL_EXTENSION",
		"ENTITLEMENT_INVALID",
		"ENTITLEMENT_UNAVAILABLE",
	]),
	"fora.v1.DisputeFailureReason": prefixed("DISPUTE_FAILURE_REASON", [
		"UNSPECIFIED",
		"TRANSACTION_NOT_FOUND",
		"REPORT_NOT_FILED",
		"WINDOW_EXPIRED",
		"DUPLICATE",
		"INELIGIBLE",
		"UNKNOWN_CRITICAL_EXTENSION",
	]),
	"fora.v1.DomainVerificationFailureReason": prefixed("DOMAIN_VERIFICATION_FAILURE_REASON", [
		"UNSPECIFIED",
		"CHALLENGE_NOT_FOUND",
		"CHALLENGE_MISMATCH",
		"CHALLENGE_EXPIRED",
		"FETCH_FAILED",
		"EXCHANGE_NOT_AUTHORIZED",
		"KEY_REGISTRATION_FAILED",
		"UNKNOWN_CRITICAL_EXTENSION",
	]),
	"fora.v1.RegistrationFailureReason": prefixed("REGISTRATION_FAILURE_REASON", [
		"UNSPECIFIED",
		"DOMAIN_NOT_VERIFIED",
		"INVALID_KEY",
		"SIGNATURE_INVALID",
		"ALREADY_REGISTERED",
		"QUOTA_EXCEEDED",
		"INVALID_REGISTRATION_DATA",
		"TERMS_DIGEST_STALE",
		"UNKNOWN_CRITICAL_EXTENSION",
	]),
	"fora.v1.RequestAuthFailureReason": prefixed("REQUEST_AUTH_FAILURE_REASON", [
		"UNSPECIFIED",
		"SIGNATURE_MISSING",
		"SIGNATURE_INVALID",
		"SIGNATURE_STALE",
	]),
	"fora.v1.RestrictionKind": prefixed("RESTRICTION_KIND", [
		"UNSPECIFIED",
		"FUNCTION",
		"GEOGRAPHY",
		"USER_TYPE",
		"OTHER",
	]),
	"fora.v1.RetrievalAuthFailureReason": prefixed("RETRIEVAL_AUTH_FAILURE_REASON", [
		"UNSPECIFIED",
		"URL_EXPIRED",
		"URL_SIGNATURE_MISSING",
		"URL_EXPIRY_MISSING",
		"URL_SIGNATURE_MISMATCH",
		"AGENT_KEY_MISSING",
		"PROOF_SIGNATURE_MISSING",
		"KEYID_MISMATCH",
		"THUMBPRINT_MISMATCH",
		"PROOF_CREATED_MISSING",
		"PROOF_EXPIRY_MISSING",
		"PROOF_EXPIRED",
		"PROOF_SIGNATURE_INVALID",
	]),
	"fora.v1.UsageReportRejectionReason": prefixed("USAGE_REPORT_REJECTION_REASON", [
		"UNSPECIFIED",
		"TRANSACTION_NOT_FOUND",
		"DUPLICATE",
		"WINDOW_EXPIRED",
		"MISSING_REQUIRED_FIELDS",
		"MALFORMED",
		"UNKNOWN_CRITICAL_EXTENSION",
	]),
};
