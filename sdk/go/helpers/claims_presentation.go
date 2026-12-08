package helpers

import (
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
)

// presentationClaims is the claim set of a fora-presentation+jwt, and the only
// reader of a presentation's claims. aud is one string: an array, even of one
// element, fails the decode, which is a Format failure.
type presentationClaims struct {
	Iss string           `json:"iss"`
	Aud string           `json:"aud"`
	Iat *jwt.NumericDate `json:"iat"`
	Exp *jwt.NumericDate `json:"exp"`
	Jti string           `json:"jti"`
	Ent []string         `json:"fora_ent"`
}

// The presentation's window: iat at most 5 seconds ahead of the verifier's
// clock, and exp at most 300 seconds after iat, both compared exactly.
const (
	presentationMaxAhead    = 5 * time.Second
	presentationMaxLifetime = 300 * time.Second
)

// presentationClaimNames is the presentation's strict claim list: all six, and
// no other.
var presentationClaimNames = []string{"iss", "aud", "iat", "exp", "jti", "fora_ent"}

// checkFormat applies the presentation's Format rules to the claims and to
// members, the names of every claim it carries: the strict claim list, iss and
// aud as hosts, the window against now, and fora_ent as an array of strings, at
// most maxPacked (none when maxPacked is below 0) and none twice. It returns the
// parsed iss and aud.
func (c *presentationClaims) checkFormat(
	members map[string]any, now time.Time, maxPacked int,
) (iss, aud Host, err error) {
	if len(members) != len(presentationClaimNames) {
		return Host{}, Host{}, refuseCheck(ReasonMalformedPresentation, "a presentation carries exactly six claims")
	}
	for _, name := range presentationClaimNames {
		if _, ok := members[name]; !ok {
			return Host{}, Host{}, refuseCheck(ReasonMalformedPresentation, "claim %s is missing", name)
		}
	}
	if iss, err = ParseHost(c.Iss); err != nil {
		return Host{}, Host{}, refuseCheck(ReasonMalformedPresentation, "iss: %w", err)
	}
	if aud, err = ParseHost(c.Aud); err != nil {
		return Host{}, Host{}, refuseCheck(ReasonMalformedPresentation, "aud: %w", err)
	}
	if c.Jti == "" || c.Ent == nil {
		return Host{}, Host{}, refuseCheck(ReasonMalformedPresentation, "jti and fora_ent are required")
	}
	if err := c.checkWindow(now); err != nil {
		return Host{}, Host{}, err
	}
	return iss, aud, checkPacked(c.Ent, maxPacked)
}

// checkWindow allows iat at most 5 seconds ahead of now and exp - iat from 0 to
// 300 seconds, compared exactly.
func (c *presentationClaims) checkWindow(now time.Time) error {
	if !dateValid(c.Iat) || !dateValid(c.Exp) {
		return refuseCheck(ReasonMalformedPresentation, "iat and exp must be NumericDates")
	}
	iat, exp := c.Iat.Time(), c.Exp.Time()
	switch {
	case iat.Sub(now) > presentationMaxAhead:
		return refuseCheck(ReasonMalformedPresentation, "iat is more than 5 seconds ahead")
	case exp.Before(iat) || exp.Sub(iat) > presentationMaxLifetime:
		return refuseCheck(ReasonMalformedPresentation, "exp - iat must be 0 to 300 seconds")
	}
	return nil
}

// checkPacked refuses more than maxPacked entitlements (none when maxPacked is
// below 0) and an entitlement packed twice.
func checkPacked(ents []string, maxPacked int) error {
	if maxPacked >= 0 && len(ents) > maxPacked {
		return refuseCheck(ReasonTooManyEntitlements, "%d entitlements, cap %d", len(ents), maxPacked)
	}
	seen := make(map[string]bool, len(ents))
	for _, e := range ents {
		if seen[e] {
			return refuseCheck(ReasonDuplicateEntitlement, "an entitlement is packed twice")
		}
		seen[e] = true
	}
	return nil
}
