package helpers

import (
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// DelegationResult is what VerifyPresentation found.
//
// Checked is false when no candidate term is gated: nothing was checked or
// fetched. Otherwise Reason is why the delegation was ignored, empty when the
// presentation verified: ReasonNoDelegation, ReasonNoPresentation, or a check
// the presentation failed. Entitlements holds one outcome per packed
// entitlement, in presentation order, when the presentation verified.
type DelegationResult struct {
	Checked      bool
	Reason       CheckReason
	Entitlements []EntitlementOutcome
	terms        map[string]Term
}

// EntitlementOutcome is one packed entitlement's result. Issuer is its
// unverified iss, the zero Host when it does not parse. Reason is why it was
// skipped, empty when Verified is set.
type EntitlementOutcome struct {
	Issuer   Host
	Reason   CheckReason
	Verified *VerifiedEntitlement
	// authorized holds the IDs of the gated terms Issuer may issue for, set
	// before any key fetch and kept when a later check fails.
	authorized map[string]bool
}

// Covering returns the covering entitlement of the gated term termID: the first
// verified entitlement, in presentation order, whose issuer may issue for the
// term and whose scopes cover any one of the term's scopes (TermCovered). It
// returns nil when none does, and for a public or unknown term.
func (r *DelegationResult) Covering(termID string) *VerifiedEntitlement {
	t, ok := r.terms[termID]
	if !ok || len(t.Scopes) == 0 || r.Reason != "" {
		return nil
	}
	for _, o := range r.Entitlements {
		if o.Verified != nil && o.authorized[termID] && TermCovered(o.Verified.Scopes, t.Scopes) {
			return o.Verified
		}
	}
	return nil
}

// Visible reports whether the term termID is visible: a public term always is,
// and a gated term when it has a covering entitlement.
func (r *DelegationResult) Visible(termID string) bool {
	t, ok := r.terms[termID]
	if !ok {
		return false
	}
	return len(t.Scopes) == 0 || r.Covering(termID) != nil
}

// Denial returns the denial reason for a purchase item of the term termID, and
// UNSPECIFIED when the item may proceed. A delegation that was ignored, absent
// or without a presentation denies with DELEGATION_INVALID; a presentation that
// packs no entitlement with ENTITLEMENT_MISSING. Otherwise the first skipped
// entitlement whose issuer may issue for the term decides
// (ENTITLEMENT_MALFORMED, _EXPIRED, _WRONG_BUYER, _UNAVAILABLE or _INVALID): a
// failed entitlement denies its own items only. With none, the term is denied
// ENTITLEMENT_INVALID, as for an issuer that may not issue for it or scopes
// that are not covered. When several reasons apply, the profile accepts any
// one of them.
func (r *DelegationResult) Denial(termID string) forav1.DenialReason {
	switch {
	case r.Visible(termID):
		return forav1.DenialReason_DENIAL_REASON_UNSPECIFIED
	case r.Reason != "":
		return forav1.DenialReason_DENIAL_REASON_DELEGATION_INVALID
	case len(r.Entitlements) == 0:
		return forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_MISSING
	}
	for _, o := range r.Entitlements {
		if o.Reason != "" && o.authorized[termID] {
			return entitlementDenial(o.Reason)
		}
	}
	return forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_INVALID
}

// entitlementDenial maps the reason one entitlement was skipped to its denial.
func entitlementDenial(r CheckReason) forav1.DenialReason {
	switch r {
	case ReasonMalformedEntitlement:
		return forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_MALFORMED
	case ReasonExpired:
		return forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_EXPIRED
	case ReasonHolderMismatch:
		return forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_WRONG_BUYER
	case ReasonDirectoryUnavailable:
		return forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_UNAVAILABLE
	default:
		return forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_INVALID
	}
}

// MayIssueFor is the issuer rule: iss may issue for the site whose fora.json is
// manifest, served by the host publisher, when iss is publisher itself or a
// host the manifest lists in catalog_contributors. Each listed domain is parsed
// with ParseHost, and one that does not parse lists nobody. It is the push
// authorization check with iss in place of the push signer. It never reads
// entitlement_endpoint. An operator's blocklist is the caller's, applied on
// top.
func MayIssueFor(iss, publisher Host, manifest *forav1.WellKnownManifest) bool {
	if iss.IsZero() {
		return false
	}
	if iss == publisher {
		return true
	}
	for _, c := range manifest.GetCatalogContributors() {
		if listed, err := ParseHost(c.GetDomain()); err == nil && listed == iss {
			return true
		}
	}
	return false
}

// authorizeFor turns the caller's issuer authorization into an entitlement
// rule over the gated terms: the IDs of the terms iss may issue for, or a
// refusal naming a block when the operator blocks iss for every term it is
// listed for, and an unlisted issuer otherwise.
func authorizeFor(verdict func(iss Host, t Term) IssuerVerdict, gated []Term) func(Host) (map[string]bool, error) {
	return func(iss Host) (map[string]bool, error) {
		ids := map[string]bool{}
		blocked := false
		for _, t := range gated {
			v := IssuerNotListed
			if verdict != nil {
				v = verdict(iss, t)
			}
			ids[t.ID] = ids[t.ID] || v == IssuerAuthorized
			blocked = blocked || v == IssuerBlocked
		}
		for _, ok := range ids {
			if ok {
				return ids, nil
			}
		}
		if blocked {
			return nil, refuseCheck(ReasonIssuerBlocked, "the operator blocks %s", iss)
		}
		return nil, refuseCheck(ReasonIssuerNotListed, "no gated term's site authorizes %s", iss)
	}
}
