// The valid instances of the cross-field corpus: one legitimately clean message per registered
// rule, so the replay in crossfield.parity.test.ts can catch a rule that over-rejects. Case data
// of that replay, split out of it to keep it under the file-length limit.

import { AiInput, AiTrain } from "../../../../gen/ts/vocab/functiontokens.ts";
import { ProtocolVersion, WellKnownManifestVersion } from "../../src/wire.ts";
import { EXCHANGE_HOST, EXCHANGE_URL, TERMS_DIGEST } from "./client.ts";

// VALID instances (one per message) — invert each mutant's single violated
// predicate so the instance is legitimately cross-field-clean. These catch
// OVER-rejection: the SDK must report NO cross-field rule-ids for them.
// The account status every GetAccountStatusResponse instance below starts from.
export const ACCOUNT = { ver: ProtocolVersion, billing_ref: "acct-1", active: true };

export const validInstances: { name: string; message: string; json: unknown }[] = [
	{
		// License.digest_required_with_uri: a uri present WITH a digest satisfies it.
		name: "License with uri+digest",
		message: "License",
		json: {
			id: "CC-BY-4.0",
			uri: "https://example.com/license",
			digest: {
				algorithm: "DIGEST_ALGORITHM_SHA256",
				value: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
			},
		},
	},
	{
		// LicenseTerm.one_restriction_per_kind: one restriction per kind is fine.
		name: "LicenseTerm with one restriction per kind",
		message: "LicenseTerm",
		json: {
			pricing: { model: "PRICING_MODEL_FREE", rate: "0" },
			restrictions: [{ kind: "RESTRICTION_KIND_FUNCTION", permitted: [AiTrain] }],
			semantics: "TERM_SEMANTICS_ENUMERATED",
		},
	},
	{
		// Obligation.share_alike.requires_scope_license: SHARE_ALIKE WITH a
		// scope_license satisfies the implication.
		name: "Obligation SHARE_ALIKE with scope_license",
		message: "Obligation",
		json: {
			kind: "OBLIGATION_KIND_SHARE_ALIKE",
			trigger: "OBLIGATION_TRIGGER_ON_USE",
			scope_license: "CC-BY-SA-4.0",
		},
	},
	{
		// Pricing.free.zero_rate: FREE with rate "0" satisfies it.
		name: "Pricing FREE with zero rate",
		message: "Pricing",
		json: { model: "PRICING_MODEL_FREE", rate: "0" },
	},
	{
		// Offer.metered.estimate_positive: a metered offer with a positive estimate on its
		// own pricing satisfies it, even when the pushed term carries none.
		name: "Offer metered with estimate",
		message: "Offer",
		json: {
			offer_id: "offer-metered",
			exchange: EXCHANGE_HOST,
			pricing: {
				model: "PRICING_MODEL_PER_UNIT",
				rate: "0.00002",
				unit: "tokens",
				estimated_quantity: 2500,
			},
			// Offer.terms.pricing_unset: the term carries no pricing, because the offer's
			// price is Offer.pricing.
			terms: [{ semantics: "TERM_SEMANTICS_ENUMERATED" }],
		},
	},
	{
		// ResourceEntry.terms.pricing_required: every catalog term carries its price.
		name: "ResourceEntry with a priced term",
		message: "ResourceEntry",
		json: {
			domain: "publisher.example",
			path: "/article",
			terms: [{ semantics: "TERM_SEMANTICS_ENUMERATED", pricing: { model: "PRICING_MODEL_FREE", rate: "0" } }],
		},
	},
	{
		// An entry with no terms has no term to price.
		name: "ResourceEntry without terms",
		message: "ResourceEntry",
		json: { domain: "publisher.example", path: "/article" },
	},
	{
		// Offer.metered.estimate_positive: a non-metered offer needs no estimate.
		name: "Offer flat without estimate",
		message: "Offer",
		json: {
			offer_id: "offer-flat",
			exchange: EXCHANGE_HOST,
			pricing: { model: "PRICING_MODEL_FLAT", rate: "1" },
		},
	},
	{
		// Offer.metered.estimate_positive: a metered offer may state no estimate at all;
		// the purchase then charges one unit.
		name: "Offer metered without estimate",
		message: "Offer",
		json: {
			offer_id: "offer-metered-unestimated",
			exchange: EXCHANGE_HOST,
			pricing: { model: "PRICING_MODEL_PER_UNIT", rate: "0.00002", unit: "tokens" },
			terms: [{ semantics: "TERM_SEMANTICS_ENUMERATED" }],
		},
	},
	{
		// Restriction.permitted_prohibited_disjoint: disjoint permitted/prohibited
		// sets satisfy it.
		name: "Restriction with disjoint permitted/prohibited",
		message: "Restriction",
		json: {
			kind: "RESTRICTION_KIND_FUNCTION",
			permitted: [AiTrain],
			prohibited: [AiInput],
		},
	},
	{
		// field_errors_scoped_to_invalid_data: the member list WITH the one reason
		// it belongs to.
		name: "RegistrationFailure INVALID_REGISTRATION_DATA with field_errors",
		message: "RegistrationFailure",
		json: {
			reason: "REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA",
			field_errors: [{ path: "/vat_id", error: "required" }],
		},
	},
	{
		// The other side: any other reason, carrying no member list.
		name: "RegistrationFailure TERMS_DIGEST_STALE without field_errors",
		message: "RegistrationFailure",
		json: { reason: "REGISTRATION_FAILURE_REASON_TERMS_DIGEST_STALE" },
	},
	{
		// terms_digest_requires_billing_ref: a digest WITH the account it hangs on.
		name: "GetAccountStatusResponse with billing_ref+terms_digest",
		message: "GetAccountStatusResponse",
		json: { ...ACCOUNT, terms_digest: TERMS_DIGEST },
	},
	{
		// An account whose Exchange publishes no terms digest, so none was recorded.
		// This is the instance that catches a predicate inverted to fire on a MISSING
		// terms_digest rather than on an accountless one.
		name: "GetAccountStatusResponse with an account and no digest",
		message: "GetAccountStatusResponse",
		json: ACCOUNT,
	},
	{
		// The answer to an agent that has not registered: no account, so no digest
		// either. Catches a predicate that fires on a missing billing_ref alone.
		name: "GetAccountStatusResponse with no account at all",
		message: "GetAccountStatusResponse",
		json: { ver: ProtocolVersion, billing_ref: "", active: false },
	},
	{
		// balances: one complete entry per currency, with the account it belongs to.
		name: "GetAccountStatusResponse with balances in two currencies",
		message: "GetAccountStatusResponse",
		json: {
			...ACCOUNT,
			balances: [
				{ amount: "10.00", currency: "EUR" },
				{ amount: "12.50", currency: "USD" },
			],
		},
	},
	{
		// A reported zero is an entry with amount "0", not an empty amount.
		name: "GetAccountStatusResponse with a zero balance",
		message: "GetAccountStatusResponse",
		json: { ...ACCOUNT, balances: [{ amount: "0", currency: "EUR" }] },
	},
	{
		// An empty list means "not reported" and is always allowed.
		name: "GetAccountStatusResponse with an empty balances list",
		message: "GetAccountStatusResponse",
		json: { ...ACCOUNT, balances: [] },
	},
	{
		// An inactive account can still report its balance.
		name: "GetAccountStatusResponse inactive account with balances",
		message: "GetAccountStatusResponse",
		json: { ...ACCOUNT, active: false, balances: [{ amount: "10.00", currency: "EUR" }] },
	},
	{
		// terms_digest_requires_terms_uri: a digest WITH the address it pins.
		name: "WellKnownManifest with terms_uri+terms_digest",
		message: "WellKnownManifest",
		json: {
			ver: WellKnownManifestVersion,
			role: "ROLE_EXCHANGE",
			domain: EXCHANGE_HOST,
			terms_uri: `${EXCHANGE_URL}/terms`,
			terms_digest: TERMS_DIGEST,
		},
	},
	{
		// The common case the rule must NOT reject: no terms document at all. Both
		// members are optional, so a manifest publishing neither is clean — this is
		// the instance that catches a predicate inverted to fire on a missing
		// terms_uri rather than on an unpinned digest.
		name: "WellKnownManifest with neither terms member",
		message: "WellKnownManifest",
		json: { ver: WellKnownManifestVersion, role: "ROLE_EXCHANGE", domain: EXCHANGE_HOST },
	},
];
