package helpers

import (
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// reference-implementation ADR-019 error contract. Failure is a typed ErrorDetail attached to the
// transport error: the Connect/gRPC Code is the coarse class, the ErrorDetail
// oneof carries the precise machine-readable reason. Clients branch on the typed
// reason, never on a human string. These helpers are the single place the SDK
// builds an ErrorDetail and reads its typed reason back — so every service and
// client speaks the contract identically instead of re-expressing it. The transport
// Code is the caller's to choose (it is service-specific policy which Code a given
// reason maps to, reference-implementation ADR-019 §Consequences).
//
// These builders and the Reason accessor are transport-neutral (they touch only
// generated *forav1 types), so this L1 package imposes no Connect dependency on a
// non-Connect consumer. The ErrorDetail↔Connect bridge — which builds/unwraps a
// *connect.Error — lives in the Connect bindings, split by direction: the EMIT half
// AsConnectError (next to the reject→connect.Code mapping) in the server binding
// sdk/go/connectserver, and the READ half ErrorDetailFrom in the client binding
// sdk/go/connect.

func base(domain, message string) *forav1.ErrorDetail {
	return &forav1.ErrorDetail{Domain: domain, Message: message}
}

// TransactionDenialDetail builds an ErrorDetail carrying a typed DenialReason.
func TransactionDenialDetail(domain, message string, reason forav1.DenialReason) *forav1.ErrorDetail {
	d := base(domain, message)
	d.Reason = &forav1.ErrorDetail_TransactionDenial{TransactionDenial: &forav1.TransactionDenial{Reason: reason}}
	return d
}

// RetrievalAuthFailureDetail builds an ErrorDetail carrying a typed RetrievalAuthFailureReason.
func RetrievalAuthFailureDetail(domain, message string, reason forav1.RetrievalAuthFailureReason) *forav1.ErrorDetail {
	d := base(domain, message)
	d.Reason = &forav1.ErrorDetail_RetrievalAuthFailure{
		RetrievalAuthFailure: &forav1.RetrievalAuthFailure{Reason: reason},
	}
	return d
}

// CatalogRejectionDetail builds an ErrorDetail carrying a typed CatalogRejectionReason.
func CatalogRejectionDetail(domain, message string, reason forav1.CatalogRejectionReason) *forav1.ErrorDetail {
	d := base(domain, message)
	d.Reason = &forav1.ErrorDetail_CatalogRejection{CatalogRejection: &forav1.CatalogRejection{Reason: reason}}
	return d
}

// RegistrationFailureDetail builds an ErrorDetail carrying a typed
// RegistrationFailureReason, plus the offending registration_data members when the
// reason is REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA.
//
// fieldErrors is variadic rather than a fourth required parameter so the six
// reasons that carry no per-member detail keep calling this with three arguments.
// It is the one *Detail builder that reaches past the reason enum: the schema
// refusal is useless without naming what failed, whereas the sibling detail lists
// (TransactionDenial.restriction_mismatches, CatalogRejection.rejected_paths) are
// still caller-set post-construction. Passing field errors with any other reason
// is a caller error — the field's contract says the list is empty otherwise.
func RegistrationFailureDetail(
	domain, message string,
	reason forav1.RegistrationFailureReason,
	fieldErrors ...*forav1.RegistrationFieldError,
) *forav1.ErrorDetail {
	d := base(domain, message)
	d.Reason = &forav1.ErrorDetail_RegistrationFailure{RegistrationFailure: &forav1.RegistrationFailure{
		Reason:      reason,
		FieldErrors: fieldErrors,
	}}
	return d
}

// DisputeFailureDetail builds an ErrorDetail carrying a typed DisputeFailureReason.
func DisputeFailureDetail(domain, message string, reason forav1.DisputeFailureReason) *forav1.ErrorDetail {
	d := base(domain, message)
	d.Reason = &forav1.ErrorDetail_DisputeFailure{DisputeFailure: &forav1.DisputeFailure{Reason: reason}}
	return d
}

// DomainVerificationFailureDetail builds an ErrorDetail carrying a typed DomainVerificationFailureReason.
func DomainVerificationFailureDetail(
	domain, message string,
	reason forav1.DomainVerificationFailureReason,
) *forav1.ErrorDetail {
	d := base(domain, message)
	d.Reason = &forav1.ErrorDetail_DomainVerificationFailure{
		DomainVerificationFailure: &forav1.DomainVerificationFailure{Reason: reason},
	}
	return d
}

// UsageReportRejectionDetail builds an ErrorDetail carrying a typed UsageReportRejectionReason.
func UsageReportRejectionDetail(domain, message string, reason forav1.UsageReportRejectionReason) *forav1.ErrorDetail {
	d := base(domain, message)
	d.Reason = &forav1.ErrorDetail_UsageReportRejection{
		UsageReportRejection: &forav1.UsageReportRejection{Reason: reason},
	}
	return d
}

// RequestAuthFailureDetail builds an ErrorDetail carrying a typed RequestAuthFailureReason.
func RequestAuthFailureDetail(domain, message string, reason forav1.RequestAuthFailureReason) *forav1.ErrorDetail {
	d := base(domain, message)
	d.Reason = &forav1.ErrorDetail_RequestAuthFailure{RequestAuthFailure: &forav1.RequestAuthFailure{Reason: reason}}
	return d
}

// Reason returns the active typed reason enum from detail — one of
// forav1.DenialReason, RetrievalAuthFailureReason, CatalogRejectionReason,
// RegistrationFailureReason, DisputeFailureReason, DomainVerificationFailureReason,
// UsageReportRejectionReason, or RequestAuthFailureReason — or nil when no reason
// is set. Callers type-switch
// on the result to branch on the failure, never on a string.
func Reason(detail *forav1.ErrorDetail) any {
	switch {
	case detail.GetTransactionDenial() != nil:
		return detail.GetTransactionDenial().GetReason()
	case detail.GetRetrievalAuthFailure() != nil:
		return detail.GetRetrievalAuthFailure().GetReason()
	case detail.GetCatalogRejection() != nil:
		return detail.GetCatalogRejection().GetReason()
	case detail.GetRegistrationFailure() != nil:
		return detail.GetRegistrationFailure().GetReason()
	case detail.GetDisputeFailure() != nil:
		return detail.GetDisputeFailure().GetReason()
	case detail.GetDomainVerificationFailure() != nil:
		return detail.GetDomainVerificationFailure().GetReason()
	case detail.GetUsageReportRejection() != nil:
		return detail.GetUsageReportRejection().GetReason()
	case detail.GetRequestAuthFailure() != nil:
		return detail.GetRequestAuthFailure().GetReason()
	default:
		return nil
	}
}
