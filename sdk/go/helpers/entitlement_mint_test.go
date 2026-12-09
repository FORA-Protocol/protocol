package helpers_test

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// TestMintEntitlement_defaults: header alg EdDSA, typ fora-entitlement+jwt and
// the key's thumbprint as kid; claims iss, sub, scope, iat, exp and jti, and no
// aud or other claim. Two mints carry different jti values.
func TestMintEntitlement_defaults(t *testing.T) {
	w := newWorld(t)
	e := w.ent(hostPaywall, "news:premium", "music:eu:*")
	first, second := w.mint(w.paywall, e), w.mint(w.paywall, e)
	wantHeader(t, first, helpers.EntitlementTokenType, w.paywall)
	_, claims := segments(t, first)
	wantMembers(t, "claims", claims, "iss", "sub", "scope", "iat", "exp", "jti")
	if string(claims["iss"]) != `"paywall.example"` || string(claims["sub"]) != strconv.Quote(harness.AgentHost) ||
		string(claims["scope"]) != `"news:premium music:eu:*"` {
		t.Errorf("claims = %s %s %s", claims["iss"], claims["sub"], claims["scope"])
	}
	if _, again := segments(t, second); string(again["jti"]) == string(claims["jti"]) {
		t.Errorf("two mints share jti %s", claims["jti"])
	}
}

// TestMintEntitlement_optionalClaims: nbf, fora_quotas and both period claims
// appear only when asked for, each quota entry is the canonical proto-JSON of a
// Quota, and no other fora_* claim is written.
func TestMintEntitlement_optionalClaims(t *testing.T) {
	w := newWorld(t)
	quota := &forav1.Quota{Metric: "accesses", Limit: 100}
	e := w.ent(hostPaywall, "news:premium")
	e.NotBefore = w.now.Add(-time.Minute)
	e.Quotas = []*forav1.Quota{quota}
	periodEnd := w.now.Add(48 * time.Hour)
	e.Period = &forav1.EntitlementPeriod{
		Start: timestamppb.New(w.now.Add(-24 * time.Hour)), End: timestamppb.New(periodEnd),
	}
	_, claims := segments(t, w.mint(w.paywall, e))
	wantMembers(t, "claims", claims, "iss", "sub", "scope", "iat", "exp", "jti", "nbf",
		"fora_quotas", "fora_period_start", "fora_period_end")
	var entries []json.RawMessage
	if err := json.Unmarshal(claims["fora_quotas"], &entries); err != nil || len(entries) != 1 {
		t.Fatalf("fora_quotas = %s", claims["fora_quotas"])
	}
	var back forav1.Quota
	if err := protojson.Unmarshal(entries[0], &back); err != nil || back.GetLimit() != 100 ||
		back.GetMetric() != quota.GetMetric() {
		t.Errorf("fora_quotas[0] = %s does not read back as the Quota: %v", entries[0], err)
	}
	if got, want := string(claims["fora_period_end"]), strconv.FormatInt(periodEnd.Unix(), 10); got != want {
		t.Errorf("fora_period_end = %s, want %s", got, want)
	}
}

// TestMintEntitlement_refusals: an exp past the period's end or past the key's
// not_after is refused with no token, and so is input the profile does not
// admit. Each case breaks one rule.
func TestMintEntitlement_refusals(t *testing.T) {
	w := newWorld(t)
	key := helpers.EntitlementSigningKey{Signer: w.paywall.Private, NotAfter: w.now.Add(36 * time.Hour)}
	for _, c := range []struct {
		name string
		edit func(*helpers.Entitlement)
		key  helpers.EntitlementSigningKey
		want helpers.CheckReason
	}{
		{"exp past the period's end", func(e *helpers.Entitlement) {
			e.Period = &forav1.EntitlementPeriod{Start: timestamppb.New(w.now.Add(-time.Hour)), End: timestamppb.New(w.now)}
		}, key, helpers.ReasonOutlivesPeriod},
		{
			"exp past the key's not_after", func(e *helpers.Entitlement) { e.ExpiresAt = w.now.Add(37 * time.Hour) },
			key, helpers.ReasonOutlivesKey,
		},
		{"a period without an end", func(e *helpers.Entitlement) {
			e.Period = &forav1.EntitlementPeriod{Start: timestamppb.New(w.now)}
		}, key, helpers.ReasonInvalidInput},
		{"no scope", func(e *helpers.Entitlement) { e.Scopes = nil }, key, helpers.ReasonInvalidInput},
		{
			"a scope with a space", func(e *helpers.Entitlement) { e.Scopes = []string{"a b"} }, key,
			helpers.ReasonInvalidInput,
		},
		{"65 scopes", func(e *helpers.Entitlement) { e.Scopes = scopeList(65, 5) }, key, helpers.ReasonInvalidInput},
		{"no iss", func(e *helpers.Entitlement) { e.Issuer = helpers.Host{} }, key, helpers.ReasonInvalidInput},
		{"no sub", func(e *helpers.Entitlement) { e.Subject = helpers.Host{} }, key, helpers.ReasonInvalidInput},
		{
			"exp not after iat", func(e *helpers.Entitlement) { e.ExpiresAt = e.IssuedAt.Add(time.Millisecond) },
			key, helpers.ReasonInvalidInput,
		},
		{
			"no not_after", func(*helpers.Entitlement) {},
			helpers.EntitlementSigningKey{Signer: w.paywall.Private},
			helpers.ReasonInvalidInput,
		},
		{
			"a signer whose key is not Ed25519", func(*helpers.Entitlement) {},
			helpers.EntitlementSigningKey{Signer: p256Signer(t), NotAfter: key.NotAfter},
			helpers.ReasonInvalidInput,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := w.ent(hostPaywall, "news:premium")
			c.edit(&e)
			jwt, err := helpers.MintEntitlement(c.key, e)
			if jwt != "" {
				t.Errorf("a refused mint returned a token")
			}
			_ = stack.Refused(t, err, string(c.want))
		})
	}
}
