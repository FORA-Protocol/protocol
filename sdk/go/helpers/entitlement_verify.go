package helpers

import (
	"context"
	"crypto/ed25519"
	"strings"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// VerifiedEntitlement is an entitlement that passed every check: its exact JWT,
// its verified claims and the issuer key bytes that verified it, which the
// Exchange keeps as evidence. ExpiresAt is its effective end: the earliest of
// exp, the period's end and the key's not_after, without leeway; a gated offer
// it unlocks expires no later. Period is nil when it carries none.
type VerifiedEntitlement struct {
	JWT       string
	Issuer    Host
	Subject   Host
	ID        string
	Scopes    []string
	IssuedAt  time.Time
	ExpiresAt time.Time
	Period    *forav1.EntitlementPeriod
	IssuerKey ed25519.PublicKey
}

// entitlementRules is what verifyEntitlement applies to one entitlement.
// authorize returns the IDs of the terms iss may issue for, or a refusal when it
// may issue for none; it runs before any key fetch.
type entitlementRules struct {
	holder    Host
	authorize func(iss Host) (map[string]bool, error)
	keys      KeySource
	maxLife   time.Duration
	now       time.Time
}

// verifyEntitlement runs the per-entitlement checks. Format and the issuer rule
// run on the unverified claims, before any key fetch; then the lifetime cap, the
// signature against the issuer's entitlement key directory, exp and nbf with the
// leeway, the holder and the period. The issuer is read as soon as iss parses,
// so a skipped entitlement keeps the terms its issuer may issue for, and a
// denial names only the items it would have covered.
func verifyEntitlement(ctx context.Context, raw string, r entitlementRules) EntitlementOutcome {
	out := EntitlementOutcome{}
	v, err := out.check(ctx, raw, r)
	if err != nil {
		out.Reason = CheckReason(RefusalReason(err))
		return out
	}
	out.Verified = v
	return out
}

func (out *EntitlementOutcome) check(
	ctx context.Context, raw string, r entitlementRules,
) (*VerifiedEntitlement, error) {
	var c entitlementClaims
	members := map[string]any{}
	tok, err := entitlementProfile.parse(raw, &c, &members)
	if err != nil {
		return nil, err
	}
	if out.Issuer, err = ParseHost(c.Iss); err == nil {
		if out.authorized, err = r.authorize(out.Issuer); err != nil {
			return nil, err
		}
	}
	if err := c.checkFormat(members); err != nil {
		return nil, err
	}
	if c.lifetimeOver(r.maxLife, r.now) {
		return nil, refuseCheck(ReasonOverLifetimeCap, "lifetime over the cap %s", r.maxLife)
	}
	return verifiedEntitlement(ctx, raw, tok, out.Issuer, r)
}

// verifiedEntitlement verifies the signature of an entitlement whose unverified
// claims passed Format, with the key its issuer's directory lists, then applies
// the checks that read the verified claims: the verified iss is the one the key
// was found by, the times, and the holder.
func verifiedEntitlement(
	ctx context.Context, raw string, tok *parsedToken, iss Host, r entitlementRules,
) (*VerifiedEntitlement, error) {
	key, err := lookupKey(ctx, r.keys, iss, tok.kid, r.now)
	if err != nil {
		return nil, err
	}
	var v entitlementClaims
	if err := tok.verify(key.Public, &v); err != nil {
		return nil, err
	}
	if verified, err := ParseHost(v.Iss); err != nil || verified != iss {
		return nil, refuseCheck(ReasonBadSignature, "the verified iss is not the one the key was found by")
	}
	if err := v.checkTime(r.now); err != nil {
		return nil, err
	}
	sub, _ := ParseHost(v.Sub) // Format parsed it
	if sub != r.holder {
		return nil, refuseCheck(ReasonHolderMismatch, "sub %q is not the holder %q", sub, r.holder)
	}
	return &VerifiedEntitlement{
		JWT: raw, Issuer: iss, Subject: sub, ID: v.Jti, Scopes: strings.Split(v.Scope, " "),
		IssuedAt: v.Iat.Time(), ExpiresAt: v.effectiveEnd(key), Period: v.period(), IssuerKey: key.Public,
	}, nil
}
