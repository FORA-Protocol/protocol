package helpers

import (
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4/json"
	"github.com/go-jose/go-jose/v4/jwt"
	"google.golang.org/protobuf/types/known/timestamppb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// entitlementClaims is the claim set of a fora-entitlement+jwt, and the only
// reader of an entitlement's claims. A claim of the wrong JSON type fails the
// decode, which is a Format failure.
type entitlementClaims struct {
	Iss         string            `json:"iss"`
	Sub         string            `json:"sub"`
	Iat         *jwt.NumericDate  `json:"iat,omitempty"`
	Nbf         *jwt.NumericDate  `json:"nbf,omitempty"`
	Exp         *jwt.NumericDate  `json:"exp,omitempty"`
	Jti         string            `json:"jti"`
	Scope       string            `json:"scope"`
	Quotas      []json.RawMessage `json:"fora_quotas,omitempty"`
	PeriodStart *jwt.NumericDate  `json:"fora_period_start,omitempty"`
	PeriodEnd   *jwt.NumericDate  `json:"fora_period_end,omitempty"`
}

// The profile's scope limits: an entitlement grants at most 64 scopes, and one
// scope is at most 255 characters.
const (
	maxScopes   = 64
	maxScopeLen = 255
)

// entitlementAllowedFora are the only fora_* claims an entitlement may carry,
// and entitlementRefused the other claims that make one invalid.
var (
	entitlementAllowedFora = map[string]bool{"fora_quotas": true, "fora_period_start": true, "fora_period_end": true}
	entitlementRefused     = []string{"status", "act", "may_act"}
)

// checkFormat applies the entitlement's Format rules to the claims and to
// members, the names of every claim it carries: the required claims, the
// optional ones that have a shape, the refused claims, the scope limits, a
// period with both ends in order, and exp after iat. Every other claim, aud
// included, is ignored.
func (c *entitlementClaims) checkFormat(members map[string]any) error {
	if err := c.checkRequired(); err != nil {
		return err
	}
	if err := checkMembers(members); err != nil {
		return err
	}
	if !optionalDateValid(members, "nbf", c.Nbf) {
		return refuseCheck(ReasonMalformedEntitlement, "nbf must be a NumericDate")
	}
	if _, present := members["fora_quotas"]; present && c.Quotas == nil {
		return refuseCheck(ReasonMalformedEntitlement, "fora_quotas must be an array")
	}
	if !c.periodValid(members) {
		return refuseCheck(ReasonMalformedEntitlement, "a period needs both claims, start before end")
	}
	return nil
}

// checkRequired checks iss and sub as hosts, iat, exp and jti, exp after iat,
// and the scope limits.
func (c *entitlementClaims) checkRequired() error {
	if _, err := ParseHost(c.Iss); err != nil {
		return refuseCheck(ReasonMalformedEntitlement, "iss: %w", err)
	}
	if _, err := ParseHost(c.Sub); err != nil {
		return refuseCheck(ReasonMalformedEntitlement, "sub: %w", err)
	}
	if c.Jti == "" || !dateValid(c.Iat) || !dateValid(c.Exp) {
		return refuseCheck(ReasonMalformedEntitlement, "iat, exp and jti are required")
	}
	if !c.Exp.Time().After(c.Iat.Time()) {
		return refuseCheck(ReasonMalformedEntitlement, "exp must be later than iat")
	}
	if err := checkScopeList(strings.Split(c.Scope, " ")); err != nil {
		return refuseCheck(ReasonMalformedEntitlement, "scope: %w", err)
	}
	return nil
}

// checkMembers refuses any fora_* claim but the three allowed, and status, act
// and may_act.
func checkMembers(members map[string]any) error {
	for name := range members {
		if strings.HasPrefix(name, "fora_") && !entitlementAllowedFora[name] {
			return refuseCheck(ReasonMalformedEntitlement, "claim %s is not allowed", name)
		}
	}
	for _, name := range entitlementRefused {
		if _, ok := members[name]; ok {
			return refuseCheck(ReasonMalformedEntitlement, "claim %s is not allowed", name)
		}
	}
	return nil
}

// periodValid holds when the entitlement carries no period claim, or both, with
// the start before the end.
func (c *entitlementClaims) periodValid(members map[string]any) bool {
	_, hasStart := members["fora_period_start"]
	_, hasEnd := members["fora_period_end"]
	if !hasStart && !hasEnd {
		return true
	}
	return dateValid(c.PeriodStart) && dateValid(c.PeriodEnd) && c.PeriodEnd.Time().After(c.PeriodStart.Time())
}

// period is the entitlement's paid period, nil when it carries none.
func (c *entitlementClaims) period() *forav1.EntitlementPeriod {
	if c.PeriodStart == nil || c.PeriodEnd == nil {
		return nil
	}
	return &forav1.EntitlementPeriod{
		Start: timestamppb.New(c.PeriodStart.Time()),
		End:   timestamppb.New(c.PeriodEnd.Time()),
	}
}

// lifetimeOver reports whether the entitlement lives longer than maxLife,
// measured from the earlier of iat and now, so an iat set in the future does
// not shorten it. A maxLife of 0 or less caps nothing.
func (c *entitlementClaims) lifetimeOver(maxLife time.Duration, now time.Time) bool {
	from := c.Iat.Time()
	if now.Before(from) {
		from = now
	}
	return maxLife > 0 && c.Exp.Time().Sub(from) > maxLife
}

// checkTime applies exp and nbf with the leeway, and the period: the
// entitlement counts while start - leeway <= now < end + leeway.
func (c *entitlementClaims) checkTime(now time.Time) error {
	if expired(c.Exp, now) {
		return refuseCheck(ReasonExpired, "exp %s plus the leeway has passed", c.Exp.Time())
	}
	if c.Nbf != nil && now.Before(c.Nbf.Time().Add(-DelegationClockLeeway)) {
		return refuseCheck(ReasonNotYetValid, "nbf %s is ahead", c.Nbf.Time())
	}
	if p := c.period(); p != nil {
		start, end := p.GetStart().AsTime(), p.GetEnd().AsTime()
		if now.Before(start.Add(-DelegationClockLeeway)) || !now.Before(end.Add(DelegationClockLeeway)) {
			return refuseCheck(ReasonOutsidePeriod, "now is outside the period")
		}
	}
	return nil
}

// effectiveEnd is the end of the entitlement: the earliest of exp, the period's
// end and the key's not_after, without leeway.
func (c *entitlementClaims) effectiveEnd(key VerificationKey) time.Time {
	end := c.Exp.Time()
	if c.PeriodEnd != nil && c.PeriodEnd.Time().Before(end) {
		end = c.PeriodEnd.Time()
	}
	if !key.NotAfter.IsZero() && key.NotAfter.Before(end) {
		end = key.NotAfter
	}
	return end
}

// expired reports whether a token whose exp is exp is expired at now, with the
// leeway: now >= exp + leeway.
func expired(exp *jwt.NumericDate, now time.Time) bool {
	return !now.Before(exp.Time().Add(DelegationClockLeeway))
}

// dateValid reports whether d is a NumericDate in the profile's range: 0 to
// MaxDelegationNumericDate seconds.
func dateValid(d *jwt.NumericDate) bool {
	return d != nil && *d >= 0 && *d <= MaxDelegationNumericDate
}

// optionalDateValid holds when the claim name is absent, or present as a date
// in range: a null is the wrong type.
func optionalDateValid(members map[string]any, name string, d *jwt.NumericDate) bool {
	if _, present := members[name]; !present {
		return true
	}
	return dateValid(d)
}

// checkScopeList refuses an empty list, an empty scope, a scope with white space,
// and a list over the profile's limits.
func checkScopeList(scopes []string) error {
	if len(scopes) == 0 || len(scopes) > maxScopes {
		return refuseCheck(ReasonInvalidInput, "an entitlement grants 1 to %d scopes", maxScopes)
	}
	for _, s := range scopes {
		if s == "" || len(s) > maxScopeLen || strings.ContainsAny(s, " \t\r\n") {
			return refuseCheck(ReasonInvalidInput, "scope %q is empty, too long or holds white space", s)
		}
	}
	return nil
}
