package helpers

import (
	"context"
	"crypto/ed25519"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
)

// BrokerCheck is everything CheckPresentationAtBroker reads. RequesterDomain is
// Requester.domain, Caller the host of the request's caller, the outermost
// signer, and Self this Broker's identity host. A zero Now means the wall clock.
type BrokerCheck struct {
	Delegation      *forav1.Delegation
	RequesterDomain Host
	Caller          Host
	Self            Host
	AgentKeys       KeySource
	Now             time.Time
}

// CheckPresentationAtBroker is a Broker's check before its fan-out. The
// presentation must name this Broker in aud and be signed by the verified
// caller, its iss must equal Requester.domain, and its signature and window must
// hold. A delegation with links is refused: link verification is not supported,
// so a Broker-to-Broker route fails safe. It applies no packing cap, which is
// each Exchange's, and verifies no entitlement.
//
// It returns the unverified iss of each packed entitlement, in order, so the
// Broker can omit the whole delegation on a branch to an Exchange that hosts no
// site that authorizes any of them. An unreadable entitlement's entry is the
// zero Host. Every refusal is a RefusalError with its CheckReason, and the
// Broker then sends the delegation to no Exchange.
func CheckPresentationAtBroker(ctx context.Context, c BrokerCheck) ([]Host, error) {
	if err := checkDelegationSize(c.Delegation); err != nil {
		return nil, err
	}
	pres, err := checkPresentation(ctx, presentationRules{
		delegation: c.Delegation, requesterDomain: c.RequesterDomain, maxPacked: -1, now: clock.At(c.Now),
		agentKeys: c.AgentKeys,
		recipientOK: func(aud, iss Host) bool {
			return !aud.IsZero() && aud == c.Self && c.Caller == iss
		},
	})
	if err != nil {
		return nil, err
	}
	issuers := make([]Host, len(pres.Ent))
	for i, raw := range pres.Ent {
		var claims entitlementClaims
		if _, err := entitlementProfile.parse(raw, &claims); err == nil {
			issuers[i], _ = ParseHost(claims.Iss)
		}
	}
	return issuers, nil
}

// ExecutionCheck is everything CheckExecutionHolder reads: the covering
// entitlement, Requester.domain, the key the item's AgentAcceptance verified
// with, and the source of WBA keys. A zero Now means the wall clock.
type ExecutionCheck struct {
	Entitlement     *VerifiedEntitlement
	RequesterDomain Host
	AcceptanceKey   ed25519.PublicKey
	AgentKeys       KeySource
	Now             time.Time
}

// CheckExecutionHolder is the execution check on a purchase item: the covering
// entitlement's sub equals Requester.domain, and the acceptance key is listed in
// that host's WBA directory, so any key the agent lists works. A refusal is a
// RefusalError: holder_mismatch for the sub, or the key's reason.
func CheckExecutionHolder(ctx context.Context, c ExecutionCheck) error {
	if c.Entitlement == nil || c.RequesterDomain.IsZero() || c.Entitlement.Subject != c.RequesterDomain {
		return refuseCheck(ReasonHolderMismatch, "sub is not Requester.domain")
	}
	kid, err := Thumbprint(c.AcceptanceKey)
	if err != nil {
		return refuseCheck(ReasonUnknownKey, "acceptance key: %w", err)
	}
	// The key source returns the key whose thumbprint is kid: the acceptance key.
	_, err = lookupKey(ctx, c.AgentKeys, c.RequesterDomain, kid, clock.At(c.Now))
	return err
}

// ReceiptCheck is what CheckReceivedEntitlement reads: the agent's own host,
// the publisher whose fora.json named the endpoint and that fora.json, and the
// source of entitlement keys. A zero Now means the wall clock.
type ReceiptCheck struct {
	Self      Host
	Publisher Host
	Manifest  *forav1.WellKnownManifest
	Keys      KeySource
	Now       time.Time
}

// CheckReceivedEntitlement is the agent's check on each entitlement it
// receives: Format, iss the publisher or a listed contributor (iss need not be
// the endpoint's host), the signature against the issuer's entitlement key
// directory, exp, nbf and the period, and sub equal to its own host. A refusal
// is a RefusalError with the CheckReason, which wraps the error the check
// failed with, so errors.Is reaches its cause, such as the key source's error;
// the agent drops the entitlement and records the reason as that issuer's last
// refusal.
func CheckReceivedEntitlement(ctx context.Context, jwt string, r ReceiptCheck) (*VerifiedEntitlement, error) {
	authorize := func(iss Host) (map[string]bool, error) {
		if MayIssueFor(iss, r.Publisher, r.Manifest) {
			return map[string]bool{}, nil
		}
		return nil, refuseCheck(ReasonIssuerNotListed, "%s is neither the publisher nor a listed contributor", iss)
	}
	var o EntitlementOutcome
	v, err := o.check(ctx, jwt, entitlementRules{
		holder: r.Self, authorize: authorize, keys: r.Keys, now: clock.At(r.Now),
	})
	if err != nil {
		return nil, refuseCheck(CheckReason(RefusalReason(err)), "received entitlement from %q: %w", o.Issuer, err)
	}
	return v, nil
}
