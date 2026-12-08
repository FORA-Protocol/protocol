package conformance

import (
	"strings"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// licensingCasesPart13 is part of the licensing cases.
func licensingCasesPart13() []validationCase {
	return []validationCase{
		{
			"requester domain empty rejected",
			&forav1.Requester{Id: "agent-1", Type: forav1.RequesterType_REQUESTER_TYPE_AGENT},
			false,
			"string.pattern",
		},
		{
			"requester domain with scheme rejected",
			&forav1.Requester{
				Id:     "agent-1",
				Domain: "https://agent.example",
				Type:   forav1.RequesterType_REQUESTER_TYPE_AGENT,
			},
			false,
			"string.pattern",
		},
		{
			"resource_identity mutability set ok",
			&forav1.ResourceIdentity{ResourceMutability: forav1.ResourceMutability_RESOURCE_MUTABILITY_STATIC},
			true,
			"",
		},
		{"resource_identity mutability unspecified rejected", &forav1.ResourceIdentity{}, false, "enum.not_in"},
		{"well_known_manifest role set ok", &forav1.WellKnownManifest{Role: forav1.Role_ROLE_AGENT}, true, ""},
		{"well_known_manifest role unspecified rejected", &forav1.WellKnownManifest{}, false, "enum.not_in"},
		// A digest pins the document at terms_uri, so publishing one without the
		// address it pins leaves nothing to check the bytes against.
		{"well_known_manifest terms_digest without terms_uri rejected", &forav1.WellKnownManifest{
			Role:        forav1.Role_ROLE_EXCHANGE,
			TermsDigest: proto.String("sha256:" + strings.Repeat("ab", 32)),
		}, false, "well_known_manifest.terms_digest_requires_terms_uri"},
		// The read-side mirror. The digest states what an ACCOUNT accepted, so it
		// cannot travel without the handle it hangs on: a reader taking it from an
		// accountless response would hold an acceptance for an account that does
		// not exist.
		{"get_account_status_response terms_digest without billing_ref rejected", &forav1.GetAccountStatusResponse{
			TermsDigest: proto.String("sha256:" + strings.Repeat("ab", 32)),
		}, false, "get_account_status_response.terms_digest_requires_billing_ref"},
		{"get_account_status_response terms_digest with billing_ref ok", &forav1.GetAccountStatusResponse{
			BillingRef:  "acct-1",
			TermsDigest: proto.String("sha256:" + strings.Repeat("ab", 32)),
		}, true, ""},
		// balances: one complete entry per currency, only with an account.
		{"get_account_status_response balances without billing_ref rejected", &forav1.GetAccountStatusResponse{
			Balances: []*forav1.Cost{{Amount: "10.00", Currency: "EUR"}},
		}, false, "get_account_status_response.balances_requires_billing_ref"},
		{"get_account_status_response balances empty amount rejected", &forav1.GetAccountStatusResponse{
			BillingRef: "acct-1",
			Balances:   []*forav1.Cost{{Currency: "EUR"}},
		}, false, "get_account_status_response.balances_entry_complete"},
		{"get_account_status_response balances lowercase currency rejected", &forav1.GetAccountStatusResponse{
			BillingRef: "acct-1",
			Balances:   []*forav1.Cost{{Amount: "10.00", Currency: "eur"}},
		}, false, "get_account_status_response.balances_entry_complete"},
		{"get_account_status_response balances four-letter currency rejected", &forav1.GetAccountStatusResponse{
			BillingRef: "acct-1",
			Balances:   []*forav1.Cost{{Amount: "10.00", Currency: "EURO"}},
		}, false, "get_account_status_response.balances_entry_complete"},
		{"get_account_status_response balances unit_cost rejected", &forav1.GetAccountStatusResponse{
			BillingRef: "acct-1",
			Balances:   []*forav1.Cost{{Amount: "10.00", Currency: "EUR", UnitCost: proto.String("0.01")}},
		}, false, "get_account_status_response.balances_no_unit_cost"},
	}
}

// licensingCasesPart14 is part of the licensing cases.
func licensingCasesPart14() []validationCase {
	return []validationCase{
		// unit_cost is proto3 optional: an empty string still counts as set.
		{"get_account_status_response balances empty unit_cost rejected", &forav1.GetAccountStatusResponse{
			BillingRef: "acct-1",
			Balances:   []*forav1.Cost{{Amount: "10.00", Currency: "EUR", UnitCost: proto.String("")}},
		}, false, "get_account_status_response.balances_no_unit_cost"},
		{"get_account_status_response balances duplicate currency rejected", &forav1.GetAccountStatusResponse{
			BillingRef: "acct-1",
			Balances:   []*forav1.Cost{{Amount: "10.00", Currency: "EUR"}, {Amount: "5.00", Currency: "EUR"}},
		}, false, "get_account_status_response.balances_currency_unique"},
		// A negative amount is refused by the nested Cost.amount pattern.
		{"get_account_status_response balances negative amount rejected", &forav1.GetAccountStatusResponse{
			BillingRef: "acct-1",
			Balances:   []*forav1.Cost{{Amount: "-1", Currency: "EUR"}},
		}, false, "string.pattern"},
		{"get_account_status_response balances two currencies ok", &forav1.GetAccountStatusResponse{
			BillingRef: "acct-1",
			Active:     true,
			Balances:   []*forav1.Cost{{Amount: "10.00", Currency: "EUR"}, {Amount: "12.50", Currency: "USD"}},
		}, true, ""},
		{"get_account_status_response balances zero amount ok", &forav1.GetAccountStatusResponse{
			BillingRef: "acct-1",
			Active:     true,
			Balances:   []*forav1.Cost{{Amount: "0", Currency: "EUR"}},
		}, true, ""},
		{"get_account_status_response no balances ok", &forav1.GetAccountStatusResponse{
			BillingRef: "acct-1",
			Active:     true,
		}, true, ""},
		{"get_account_status_response balances on inactive account ok", &forav1.GetAccountStatusResponse{
			BillingRef: "acct-1",
			Balances:   []*forav1.Cost{{Amount: "10.00", Currency: "EUR"}},
		}, true, ""},
		{"well_known_manifest terms_digest with terms_uri ok", &forav1.WellKnownManifest{
			Role:        forav1.Role_ROLE_EXCHANGE,
			TermsUri:    proto.String("https://" + exampleExchange + "/terms"),
			TermsDigest: proto.String("sha256:" + strings.Repeat("ab", 32)),
		}, true, ""},
		// field_errors is member-level detail for the schema refusal; any other
		// reason carrying it is detail that does not apply to the refusal.
		{"registration_failure field_errors with stale-terms reason rejected", &forav1.RegistrationFailure{
			Reason:      forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_TERMS_DIGEST_STALE,
			FieldErrors: []*forav1.RegistrationFieldError{{Path: "/vat_id", Error: "required"}},
		}, false, "registration_failure.field_errors_scoped_to_invalid_data"},
		{"registration_failure field_errors with invalid-data reason ok", &forav1.RegistrationFailure{
			Reason:      forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA,
			FieldErrors: []*forav1.RegistrationFieldError{{Path: "/vat_id", Error: "required"}},
		}, true, ""},
		{"registration_failure stale-terms without field_errors ok", &forav1.RegistrationFailure{
			Reason: forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_TERMS_DIGEST_STALE,
		}, true, ""},
		{"well_known_manifest terms_uri without digest ok", &forav1.WellKnownManifest{
			Role:     forav1.Role_ROLE_EXCHANGE,
			TermsUri: proto.String("https://" + exampleExchange + "/terms"),
		}, true, ""},
		{
			"dispute_request reason set ok",
			&forav1.DisputeRequest{
				IdempotencyKey: "idem-dr-x",
				Exchange:       exampleExchange,
				Reason:         forav1.DisputeReason_DISPUTE_REASON_CONTENT_MISMATCH,
			},
			true,
			"",
		},
	}
}

// licensingCasesPart15 is part of the licensing cases.
func licensingCasesPart15() []validationCase {
	return []validationCase{
		{
			"dispute_request reason unspecified rejected",
			&forav1.DisputeRequest{IdempotencyKey: "idem-dr-x", Exchange: exampleExchange},
			false,
			"enum.not_in",
		},
		{"usage consumed_unit empty ok", &forav1.Usage{}, true, ""},
		{"usage consumed_unit bare ok", &forav1.Usage{ConsumedUnit: proto.String("tokens")}, true, ""},
		{
			"usage consumed_unit space rejected",
			&forav1.Usage{ConsumedUnit: proto.String("two words")},
			false,
			"string.pattern",
		},
	}
}
