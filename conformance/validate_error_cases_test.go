package conformance

import (
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// idempotencyCasesPart1 is part of the idempotency-key cases.
func idempotencyCasesPart1() []validationCase {
	return []validationCase{
		{
			"transaction empty key rejected",
			&forav1.TransactionRequest{
				IdempotencyKey: "",
				Requester:      exampleRequester(),
				Items: []*forav1.TransactionItem{
					{
						Offer: &forav1.Offer{
							OfferId:  "of_1",
							Exchange: exampleExchange,
							Pricing:  freePricing(),
							Terms:    freeTerms(),
						},
					},
				},
			},
			false,
			"string.min_len",
		},
		{
			"transaction key ok",
			&forav1.TransactionRequest{
				IdempotencyKey: "idem-tx-1",
				Requester:      exampleRequester(),
				Items: []*forav1.TransactionItem{
					{
						Offer: &forav1.Offer{
							OfferId:  "of_1",
							Exchange: exampleExchange,
							Pricing:  freePricing(),
							Terms:    freeTerms(),
						},
					},
				},
			},
			true,
			"",
		},
		{
			"transaction empty items rejected",
			&forav1.TransactionRequest{IdempotencyKey: "idem-tx-empty", Requester: exampleRequester()},
			false,
			"repeated.min_items",
		},
		// A query and a purchase name their requester: the message is required, so
		// an absent one cannot skip the Requester.id and Requester.domain rules.
		{
			"transaction without requester rejected",
			&forav1.TransactionRequest{
				IdempotencyKey: "idem-tx-nr",
				Items: []*forav1.TransactionItem{
					{
						Offer: &forav1.Offer{
							OfferId:  "of_1",
							Exchange: exampleExchange,
							Pricing:  freePricing(),
							Terms:    freeTerms(),
						},
					},
				},
			},
			false,
			"required",
		},
	}
}

// idempotencyCasesPart2 is part of the idempotency-key cases.
func idempotencyCasesPart2() []validationCase {
	return []validationCase{
		{"resource query without requester rejected", &forav1.ResourceQuery{}, false, "required"},
		{"discovery request without requester rejected", &forav1.DiscoveryRequest{}, false, "required"},
		{
			"usage report empty key rejected",
			&forav1.UsageReport{IdempotencyKey: "", Exchange: exampleExchange},
			false,
			"string.min_len",
		},
		{"usage report key ok", &forav1.UsageReport{IdempotencyKey: "idem-ur-1", Exchange: exampleExchange}, true, ""},
		{
			"dispute empty key rejected",
			&forav1.DisputeRequest{
				IdempotencyKey: "",
				Exchange:       exampleExchange,
				Reason:         forav1.DisputeReason_DISPUTE_REASON_CONTENT_MISMATCH,
			},
			false,
			"string.min_len",
		},
		{
			"dispute key ok",
			&forav1.DisputeRequest{
				IdempotencyKey: "idem-dr-1",
				Exchange:       exampleExchange,
				Reason:         forav1.DisputeReason_DISPUTE_REASON_CONTENT_MISMATCH,
			},
			true,
			"",
		},
	}
}

// errorDetailCasesPart1 is part of the error-detail cases.
func errorDetailCasesPart1() []validationCase {
	return []validationCase{
		// TransactionDenial — reuses DenialReason, including the entitlement family.
		{
			"transaction_denial valid",
			&forav1.TransactionDenial{Reason: forav1.DenialReason_DENIAL_REASON_INSUFFICIENT_BALANCE},
			true,
			"",
		},
		{
			"transaction_denial entitlement valid",
			&forav1.TransactionDenial{Reason: forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_NOT_GRANTED},
			true,
			"",
		},
		{
			"transaction_denial unspecified rejected",
			&forav1.TransactionDenial{Reason: forav1.DenialReason_DENIAL_REASON_UNSPECIFIED},
			false,
			"enum.not_in",
		},
		{
			"transaction_denial undefined int rejected",
			&forav1.TransactionDenial{Reason: forav1.DenialReason(9999)},
			false,
			"enum.defined_only",
		},

		// One representative valid + zero-rejected case per remaining detail.
		{
			"catalog_rejection valid",
			&forav1.CatalogRejection{Reason: forav1.CatalogRejectionReason_CATALOG_REJECTION_REASON_TENANT_MISMATCH},
			true,
			"",
		},
		{
			"catalog_rejection unspecified rejected",
			&forav1.CatalogRejection{Reason: forav1.CatalogRejectionReason_CATALOG_REJECTION_REASON_UNSPECIFIED},
			false,
			"enum.not_in",
		},
		{
			"registration_failure valid",
			&forav1.RegistrationFailure{
				Reason: forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_INVALID_KEY,
			},
			true,
			"",
		},
		{
			"registration_failure unspecified rejected",
			&forav1.RegistrationFailure{
				Reason: forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_UNSPECIFIED,
			},
			false,
			"enum.not_in",
		},
	}
}

// errorDetailCasesPart2 is part of the error-detail cases.
func errorDetailCasesPart2() []validationCase {
	return []validationCase{
		// Schema-enforcement refusal: the reason travels with the offending
		// registration_data members. The per-field length bounds and the
		// max_items boundary are generated corpus coverage
		// (RegistrationFieldError/*, RegistrationFailure/field_errors/too_many);
		// what the generator cannot express is a MULTI-member refusal, and that
		// the empty path — a legal RFC 6901 pointer to registration_data itself,
		// for the whole-object failure that belongs to no single member — is
		// accepted rather than read as an unset field.
		{"registration_failure invalid data with field errors valid", &forav1.RegistrationFailure{
			Reason: forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA,
			FieldErrors: []*forav1.RegistrationFieldError{
				{Path: "/vat_id", Error: "must match ^[A-Z]{2}[0-9]+$"},
				{Path: "/address/postal_code", Error: "required"},
				{Path: "", Error: "matched 2 branches of oneOf, exactly 1 required"},
			},
		}, true, ""},
		{
			"dispute_failure valid",
			&forav1.DisputeFailure{Reason: forav1.DisputeFailureReason_DISPUTE_FAILURE_REASON_REPORT_NOT_FILED},
			true,
			"",
		},
		{
			"dispute_failure unspecified rejected",
			&forav1.DisputeFailure{Reason: forav1.DisputeFailureReason_DISPUTE_FAILURE_REASON_UNSPECIFIED},
			false,
			"enum.not_in",
		},
		{
			"domain_verification_failure valid",
			&forav1.DomainVerificationFailure{
				Reason: forav1.DomainVerificationFailureReason_DOMAIN_VERIFICATION_FAILURE_REASON_CHALLENGE_MISMATCH,
			},
			true,
			"",
		},
		{
			"domain_verification_failure unspecified rejected",
			&forav1.DomainVerificationFailure{
				Reason: forav1.DomainVerificationFailureReason_DOMAIN_VERIFICATION_FAILURE_REASON_UNSPECIFIED,
			},
			false,
			"enum.not_in",
		},
		{
			"retrieval_auth_failure valid",
			&forav1.RetrievalAuthFailure{
				Reason: forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_THUMBPRINT_MISMATCH,
			},
			true,
			"",
		},
		{
			"retrieval_auth_failure unspecified rejected",
			&forav1.RetrievalAuthFailure{
				Reason: forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_UNSPECIFIED,
			},
			false,
			"enum.not_in",
		},
	}
}

// errorDetailCasesPart3 is part of the error-detail cases.
func errorDetailCasesPart3() []validationCase {
	return []validationCase{
		{
			"usage_report_rejection valid",
			&forav1.UsageReportRejection{
				Reason: forav1.UsageReportRejectionReason_USAGE_REPORT_REJECTION_REASON_DUPLICATE,
			},
			true,
			"",
		},
		{
			"usage_report_rejection unspecified rejected",
			&forav1.UsageReportRejection{
				Reason: forav1.UsageReportRejectionReason_USAGE_REPORT_REJECTION_REASON_UNSPECIFIED,
			},
			false,
			"enum.not_in",
		},
		{
			"request_auth_failure valid",
			&forav1.RequestAuthFailure{
				Reason: forav1.RequestAuthFailureReason_REQUEST_AUTH_FAILURE_REASON_SIGNATURE_STALE,
			},
			true,
			"",
		},
		{
			"request_auth_failure unspecified rejected",
			&forav1.RequestAuthFailure{Reason: forav1.RequestAuthFailureReason_REQUEST_AUTH_FAILURE_REASON_UNSPECIFIED},
			false,
			"enum.not_in",
		},

		// ErrorDetail wrapper: carries a generic class (no typed reason) or a valid
		// typed detail; a nested invalid reason fails through the wrapper.
		{
			"error_detail generic class only ok",
			&forav1.ErrorDetail{Message: "internal", Domain: "fora.v1.ExchangeService"},
			true,
			"",
		},
		{
			"error_detail with valid detail ok",
			&forav1.ErrorDetail{
				Reason: &forav1.ErrorDetail_TransactionDenial{
					TransactionDenial: &forav1.TransactionDenial{
						Reason: forav1.DenialReason_DENIAL_REASON_RATE_LIMITED,
					},
				},
			},
			true,
			"",
		},
		{
			"error_detail with unspecified nested reason rejected",
			&forav1.ErrorDetail{
				Reason: &forav1.ErrorDetail_TransactionDenial{
					TransactionDenial: &forav1.TransactionDenial{Reason: forav1.DenialReason_DENIAL_REASON_UNSPECIFIED},
				},
			},
			false,
			"enum.not_in",
		},
	}
}
