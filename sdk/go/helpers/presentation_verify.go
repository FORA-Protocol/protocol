package helpers

import (
	"context"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
)

// Term is one candidate license term as the verifier sees it: an ID the caller
// chooses, the publisher's host (CatalogEntry.Domain) and LicenseTerm.scopes. At
// execution the Exchange passes the term the signed offer carries.
type Term struct {
	ID        string
	Publisher Host
	Scopes    []string
}

// IssuerVerdict is the caller's issuer authorization for one entitlement iss and
// one term: whether iss is the term's publisher or a host its fora.json lists in
// catalog_contributors (MayIssueFor), and whether this Exchange's operator
// blocks it. The zero value is IssuerNotListed, so an unset verdict authorizes
// nothing.
type IssuerVerdict int

// The issuer verdicts.
const (
	IssuerNotListed IssuerVerdict = iota
	IssuerAuthorized
	IssuerBlocked
)

// DelegationCheck is everything VerifyPresentation reads.
//
// RequesterDomain is Requester.domain. Caller is the host of the request's
// caller, the outermost signer (OutermostSigner and SignerHost, which names a
// host only for a key a DirectoryKeyResolver found in that signer's directory),
// and Self this Exchange's own identity. AuthorizeIssuer answers for each
// entitlement iss and gated term, and no key is fetched for an iss it does not
// authorize for any gated term; a nil AuthorizeIssuer authorizes nothing. AgentKeys resolves keys
// in WBA directories, and EntitlementKeys in entitlement key directories.
// MaxPacked is the cap this Exchange publishes, 5 when 0 or below.
// MaxEntitlementLifetime, when above 0, caps an entitlement's lifetime, from the
// earlier of its iat and Now to its exp. A zero Now means the wall clock.
type DelegationCheck struct {
	Delegation             *forav1.Delegation
	RequesterDomain        Host
	Caller                 Host
	Self                   Host
	Terms                  []Term
	MaxPacked              int
	AuthorizeIssuer        func(iss Host, t Term) IssuerVerdict
	AgentKeys              KeySource
	EntitlementKeys        KeySource
	MaxEntitlementLifetime time.Duration
	Now                    time.Time
}

// VerifyPresentation verifies a profile 1.1 delegation against the candidate
// terms and reports at two levels: the delegation as a whole, and each packed
// entitlement in presentation order.
//
// The only error is a refusal for delegation_too_large: a delegation over 32768
// bytes serialized, ext included, which is INVALID_ARGUMENT for the whole
// request. It is checked before anything is parsed. When no term is gated,
// nothing else is checked or fetched and Checked is false. The verifier reads
// neither the deprecated Delegation fields nor Requester.scopes, and it caches
// nothing: every call asks the key sources, which apply the current revocation
// lists.
func VerifyPresentation(ctx context.Context, c DelegationCheck) (*DelegationResult, error) {
	if err := checkDelegationSize(c.Delegation); err != nil {
		return nil, err
	}
	res := &DelegationResult{terms: map[string]Term{}}
	var gated []Term
	for _, t := range c.Terms {
		res.terms[t.ID] = t
		if len(t.Scopes) > 0 {
			gated = append(gated, t)
		}
	}
	if len(gated) == 0 {
		return res, nil
	}
	res.Checked = true
	now := clock.At(c.Now)
	pres, err := checkPresentation(ctx, presentationRules{
		delegation: c.Delegation, requesterDomain: c.RequesterDomain, maxPacked: packedCap(c.MaxPacked),
		recipientOK: exchangeRecipient(c.Caller, c.Self), agentKeys: c.AgentKeys, now: now,
	})
	if err != nil {
		res.Reason = CheckReason(RefusalReason(err))
		return res, nil
	}
	for _, raw := range pres.Ent {
		res.Entitlements = append(res.Entitlements, verifyEntitlement(ctx, raw, entitlementRules{
			holder:    pres.agent,
			authorize: authorizeFor(c.AuthorizeIssuer, gated),
			keys:      c.EntitlementKeys,
			maxLife:   c.MaxEntitlementLifetime,
			now:       now,
		}))
	}
	return res, nil
}

// exchangeRecipient is the Exchange's recipient rule: aud names the caller, or
// this Exchange when the agent itself is the caller.
func exchangeRecipient(caller, self Host) func(aud, iss Host) bool {
	return func(aud, iss Host) bool {
		return !aud.IsZero() && (aud == caller || (aud == self && caller == iss))
	}
}

// presentationRules is what checkPresentation applies. A maxPacked below 0
// bounds nothing.
type presentationRules struct {
	delegation      *forav1.Delegation
	requesterDomain Host
	maxPacked       int
	recipientOK     func(aud, iss Host) bool
	agentKeys       KeySource
	now             time.Time
}

// verifiedPresentation is a presentation that passed: its verified claims and
// its iss as a Host.
type verifiedPresentation struct {
	presentationClaims
	agent Host
}

// checkPresentation applies Format, the recipient rule and the agent check to
// the unverified presentation before it fetches the agent's key, then the
// signature and exp with the leeway.
func checkPresentation(ctx context.Context, r presentationRules) (*verifiedPresentation, error) {
	raw, err := presentationOf(r.delegation)
	if err != nil {
		return nil, err
	}
	var c presentationClaims
	members := map[string]any{}
	tok, err := presentationProfile.parse(raw, &c, &members)
	if err != nil {
		return nil, err
	}
	iss, aud, err := c.checkFormat(members, r.now, r.maxPacked)
	if err != nil {
		return nil, err
	}
	if !r.recipientOK(aud, iss) {
		return nil, refuseCheck(ReasonAudienceMismatch, "aud %q does not name the caller", aud)
	}
	if iss != r.requesterDomain {
		return nil, refuseCheck(ReasonAgentMismatch, "iss %q is not Requester.domain", iss)
	}
	key, err := lookupKey(ctx, r.agentKeys, iss, tok.kid, r.now)
	if err != nil {
		return nil, err
	}
	return verifiedPresentationOf(tok, key, c.Iss, r.now)
}

// presentationOf returns the delegation's presentation, or the reason it has
// none to verify: no delegation, no presentation, or links, which are not
// verified.
func presentationOf(d *forav1.Delegation) (string, error) {
	switch {
	case d == nil:
		return "", refuseCheck(ReasonNoDelegation, "the request carries no delegation")
	case d.GetPresentation() == "":
		return "", refuseCheck(ReasonNoPresentation, "the delegation carries no presentation")
	case len(d.GetLinks()) > 0:
		return "", refuseCheck(ReasonLinksUnsupported, "Broker links are not verified")
	}
	return d.GetPresentation(), nil
}

// verifiedPresentationOf verifies the presentation's signature with key, then
// checks that the verified iss is iss, the one the key was found by, and exp
// with the leeway.
func verifiedPresentationOf(tok *parsedToken, key VerificationKey, iss string, now time.Time) (
	*verifiedPresentation, error,
) {
	out := &verifiedPresentation{}
	if err := tok.verify(key.Public, &out.presentationClaims); err != nil {
		return nil, err
	}
	agent, err := ParseHost(out.Iss)
	if err != nil || out.Iss != iss {
		return nil, refuseCheck(ReasonBadSignature, "the verified iss is not the one the key was found by")
	}
	if expired(out.Exp, now) {
		return nil, refuseCheck(ReasonExpired, "exp %s plus the leeway has passed", out.Exp.Time())
	}
	out.agent = agent
	return out, nil
}
