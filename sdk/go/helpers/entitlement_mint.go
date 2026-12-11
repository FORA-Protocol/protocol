package helpers

import (
	"crypto"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4/json"
	"github.com/go-jose/go-jose/v4/jwt"
	"google.golang.org/protobuf/encoding/protojson"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
)

// Entitlement is what an issuer grants one agent, the claims MintEntitlement
// signs. Issuer is the issuer's host and Subject the agent's host. ID is the
// jti; an empty ID gets a fresh random one. A zero IssuedAt means the wall
// clock. NotBefore, Quotas and Period are optional: a zero NotBefore, no quotas
// and a nil Period add no claim. Times are signed in whole seconds.
type Entitlement struct {
	Issuer    Host
	Subject   Host
	Scopes    []string
	IssuedAt  time.Time
	NotBefore time.Time
	ExpiresAt time.Time
	ID        string
	Quotas    []*forav1.Quota
	Period    *forav1.EntitlementPeriod
}

// EntitlementSigningKey is a key from the issuer's entitlement key directory,
// an Ed25519 crypto.Signer such as an ed25519.PrivateKey, and the not_after the
// directory states for it. An entitlement never outlives it.
type EntitlementSigningKey struct {
	Signer   crypto.Signer
	NotAfter time.Time
}

// MintEntitlement signs e as a fora-entitlement+jwt with key: compact
// serialization, alg EdDSA, typ fora-entitlement+jwt, and the key's RFC 7638
// thumbprint as kid. The claims are iss, sub, the space-separated scope, iat,
// exp and jti, and no aud; nbf, fora_quotas (each entry the canonical proto-JSON
// of a Quota) and both period claims only when e sets them. It writes no other
// claim, and it checks what it signs with the verifier's Format rules, so it
// never emits a token the verifier refuses as malformed.
//
// The lifetime is the caller's: MintEntitlement never shortens it. An exp past
// the period's end or past the key's NotAfter is refused, so the caller cuts the
// lifetime before it calls.
func MintEntitlement(key EntitlementSigningKey, e Entitlement) (string, error) {
	c, err := entitlementClaimsOf(e)
	if err != nil {
		return "", err
	}
	members := map[string]any{}
	if err := remarshal(c, &members); err != nil {
		return "", refuseCheck(ReasonInvalidInput, "claims: %w", err)
	}
	if err := c.checkFormat(members); err != nil {
		return "", refuseCheck(ReasonInvalidInput, "%w", err)
	}
	if err := checkMintBounds(key, c); err != nil {
		return "", err
	}
	return signProfileToken(EntitlementTokenType, key.Signer, c)
}

// entitlementClaimsOf writes e as claims, in whole seconds.
func entitlementClaimsOf(e Entitlement) (*entitlementClaims, error) {
	if e.Issuer.IsZero() || e.Subject.IsZero() {
		return nil, refuseCheck(ReasonInvalidInput, "iss and sub are required")
	}
	// Each scope is checked before the list is joined, so a scope that holds a
	// space cannot turn into two.
	if err := checkScopeList(e.Scopes); err != nil {
		return nil, err
	}
	c := &entitlementClaims{
		Iss:   e.Issuer.String(),
		Sub:   e.Subject.String(),
		Iat:   jwt.NewNumericDate(clock.At(e.IssuedAt)),
		Exp:   jwt.NewNumericDate(e.ExpiresAt),
		Jti:   tokenID(e.ID),
		Scope: strings.Join(e.Scopes, " "),
	}
	if !e.NotBefore.IsZero() {
		c.Nbf = jwt.NewNumericDate(e.NotBefore)
	}
	if e.Period != nil {
		c.PeriodStart = jwt.NewNumericDate(e.Period.GetStart().AsTime())
		c.PeriodEnd = jwt.NewNumericDate(e.Period.GetEnd().AsTime())
	}
	for _, q := range e.Quotas {
		raw, err := protojson.Marshal(q)
		if err != nil {
			return nil, refuseCheck(ReasonInvalidInput, "fora_quotas: %w", err)
		}
		// The library writes a RawMessage compacted, so the white space protojson
		// varies on purpose never reaches the claim.
		c.Quotas = append(c.Quotas, raw)
	}
	return c, nil
}

// checkMintBounds refuses an exp past the key's not_after or the period's end.
func checkMintBounds(key EntitlementSigningKey, c *entitlementClaims) error {
	if key.Signer == nil || key.NotAfter.IsZero() {
		return refuseCheck(ReasonInvalidInput, "the signing key and its not_after are required")
	}
	exp := c.Exp.Time()
	if exp.After(key.NotAfter) {
		return refuseCheck(ReasonOutlivesKey, "exp %s is past the key's not_after %s", exp, key.NotAfter)
	}
	if c.PeriodEnd != nil && exp.After(c.PeriodEnd.Time()) {
		return refuseCheck(ReasonOutlivesPeriod, "exp %s is past the period's end %s", exp, c.PeriodEnd.Time())
	}
	return nil
}

// remarshal writes v as JSON and reads it into dest, through the library's JSON
// package, so dest holds the members the signed claims will carry.
func remarshal(v, dest any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dest)
}
