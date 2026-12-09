package helpers_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestVerifyPresentation_entitlementFormat: each Format failure skips that
// entitlement alone, and the valid one packed beside it still counts. Claims a
// verifier ignores, aud and a vendor claim among them, leave it valid. Each
// case breaks one rule of the claims base, which verifies.
func TestVerifyPresentation_entitlementFormat(t *testing.T) {
	w := newWorld(t)
	valid := w.mint(w.paywall, w.ent(hostPaywall, "news:premium"))
	base := w.entClaims("news:basic")
	kid := stack.Thumbprint(t, w.paywall)
	malformed := helpers.ReasonMalformedEntitlement
	hdr := func(extra string) string { return header(helpers.EntitlementTokenType, kid, extra) }
	alg := func(a string) string { return fmt.Sprintf(`{"alg":%q,"typ":"fora-entitlement+jwt","kid":%q}`, a, kid) }
	typ := func(typ string) string { return header(typ, kid, "") }
	scopes := func(n, size int) string { return strings.Join(scopeList(n, size), " ") }
	for _, c := range []struct {
		name string
		raw  string
		want helpers.CheckReason
	}{
		{"the claims base", w.craftEnt("", base, ""), "ok"},
		{"no jti", w.craftEnt("", with(base, "jti", nil), ""), malformed},
		{"no iat", w.craftEnt("", with(base, "iat", nil), ""), malformed},
		{"an iss that is a URL", w.craftEnt("", with(base, "iss", "https://paywall.example"), ""), malformed},
		{"a sub with a trailing dot", w.craftEnt("", with(base, "sub", harness.AgentHost+"."), ""), malformed},
		{"no scope", w.craftEnt("", with(base, "scope", nil), ""), malformed},
		{"a scope list with two spaces", w.craftEnt("", with(base, "scope", "news:a  news:b"), ""), malformed},
		{"a period start without an end", w.craftEnt("", with(base, "fora_period_start", w.now.Unix()), ""), malformed},
		{"exp not after iat", w.craftEnt("", with(base, "exp", base["iat"]), ""), malformed},
		{"exp is a string", w.craftEnt("", with(base, "exp", fmt.Sprint(base["exp"])), ""), malformed},
		{"nbf is null", w.craftEnt("", base, `"nbf":null`), malformed},
		{"fora_quotas is null", w.craftEnt("", base, `"fora_quotas":null`), malformed},
		{"fora_quotas is an object", w.craftEnt("", with(base, "fora_quotas", map[string]int{"limit": 1}), ""), malformed},
		{"fora_extra", w.craftEnt("", with(base, "fora_extra", 1), ""), malformed},
		{"status", w.craftEnt("", with(base, "status", "active"), ""), malformed},
		{"act", w.craftEnt("", with(base, "act", map[string]string{"sub": "x"}), ""), malformed},
		{"may_act", w.craftEnt("", with(base, "may_act", map[string]string{"sub": "x"}), ""), malformed},
		{"two iss members", w.craftEnt("", base, `"iss":"paywall.example"`), malformed},
		{"two alg header members", w.craftEnt(hdr(`"alg":"EdDSA"`), base, ""), malformed},
		{"alg none", w.craftEnt(alg("none"), base, ""), malformed},
		{"alg HS256", w.craftEnt(alg("HS256"), base, ""), malformed},
		{"a jwk header", w.craftEnt(hdr(`"jwk":{"kty":"OKP"}`), base, ""), malformed},
		{"a crit header", w.craftEnt(hdr(`"crit":["exp"]`), base, ""), malformed},
		{"a b64 header", w.craftEnt(hdr(`"b64":false`), base, ""), malformed},
		{"base64url padding", w.craftEnt("", base, "") + "=", malformed},
		{"a presentation in fora_ent", w.pack(vectorio.ExchangeHost).GetPresentation(), malformed},
		{"a duplicate member inside fora_quotas", w.craftEnt("", with(base, "fora_quotas",
			json.RawMessage(`[{"metric":"accesses","metric":"spend","limit":1}]`)), ""), malformed},
		{"65 scopes", w.craftEnt("", with(base, "scope", scopes(65, 10)), ""), malformed},
		{"a scope of 256 characters", w.craftEnt("", with(base, "scope", scopes(1, 256)), ""), malformed},
		{"64 scopes", w.craftEnt("", with(base, "scope", scopes(64, 10)), ""), "ok"},
		{"a scope of 255 characters", w.craftEnt("", with(base, "scope", scopes(1, 255)), ""), "ok"},
		{"a vendor claim plan_id", w.craftEnt("", with(base, "plan_id", "gold"), ""), "ok"},
		{"an aud claim", w.craftEnt("", with(base, "aud", []string{"anyone.example"}), ""), "ok"},
		{"typ in capitals", w.craftEnt(typ("FORA-ENTITLEMENT+JWT"), base, ""), "ok"},
		{"typ with application/", w.craftEnt(typ("application/fora-entitlement+jwt"), base, ""), "ok"},
		{"alg Ed25519", w.craftEnt(alg("Ed25519"), base, ""), "ok"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := w.verifyAt(w.now, c.raw, valid)
			if got := outcomes(res); !slices.Equal(got, []helpers.CheckReason{c.want, "ok"}) {
				t.Fatalf("outcomes = %v, want [%s ok]", got, c.want)
			}
			if !res.Visible("premium") {
				t.Error("the valid entitlement beside it stopped counting")
			}
		})
	}
}

// TestVerifyPresentation_entitlementTimes: nbf and exp get 60 seconds of
// leeway, and the result returns exp as the entitlement's bound.
func TestVerifyPresentation_entitlementTimes(t *testing.T) {
	w := newWorld(t)
	notYet := w.ent(hostPaywall, "news:premium")
	notYet.NotBefore = w.now.Add(59 * time.Second)
	later := w.ent(hostPaywall, "news:premium")
	later.NotBefore = w.now.Add(61 * time.Second)
	if got := outcomes(w.verifyAt(w.now, w.mint(w.paywall, notYet), w.mint(w.paywall, later))); !slices.Equal(
		got, []helpers.CheckReason{"ok", helpers.ReasonNotYetValid}) {
		t.Errorf("nbf 59s and 61s ahead: %v", got)
	}
	e := w.ent(hostPaywall, "news:premium")
	raw := w.mint(w.paywall, e)
	res := w.verifyAt(e.ExpiresAt.Add(59*time.Second), raw)
	if c := res.Covering("premium"); c == nil || !c.ExpiresAt.Equal(e.ExpiresAt) {
		t.Errorf("59s past exp: covering %+v, want it counted with its exp as the bound", c)
	}
	res = w.verifyAt(e.ExpiresAt.Add(60*time.Second), raw)
	if got := outcomes(res); !slices.Equal(got, []helpers.CheckReason{helpers.ReasonExpired}) {
		t.Errorf("60s past exp: %v", got)
	}
	if got := res.Denial("premium"); got != forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_EXPIRED {
		t.Errorf("Denial = %v, want ENTITLEMENT_EXPIRED", got)
	}
}

// TestVerifyPresentation_period: a period counts from its start inclusive to its
// end exclusive, both with the leeway, and an exp past the period's end is
// bounded by it.
func TestVerifyPresentation_period(t *testing.T) {
	w := newWorld(t)
	start, end := w.now.Add(-15*24*time.Hour), w.now.Add(15*24*time.Hour)
	claims := with(with(with(with(w.entClaims("news:premium"),
		"iat", start.Add(-48*time.Hour).Unix()), "exp", end.Add(48*time.Hour).Unix()),
		"fora_period_start", start.Unix()), "fora_period_end", end.Unix())
	raw := w.craftEnt("", claims, "")
	for _, c := range []struct {
		at   time.Time
		want helpers.CheckReason
	}{
		{start.Add(-61 * time.Second), helpers.ReasonOutsidePeriod},
		{start.Add(-60 * time.Second), "ok"},
		{w.now, "ok"},
		{end.Add(59 * time.Second), "ok"},
		{end.Add(60 * time.Second), helpers.ReasonOutsidePeriod},
	} {
		if got := outcomes(w.verifyAt(c.at, raw)); !slices.Equal(got, []helpers.CheckReason{c.want}) {
			t.Errorf("at %s: %v, want %s", c.at, got, c.want)
		}
	}
	c := w.verifyAt(w.now, raw).Covering("premium")
	if c == nil || !c.ExpiresAt.Equal(end) || !c.Period.GetEnd().AsTime().Equal(end) ||
		!c.Period.GetStart().AsTime().Equal(start) {
		t.Errorf("covering = %+v, want the period and a bound at the period's end", c)
	}
}

// TestVerifyPresentation_mintedPeriod: an entitlement the mint helper writes
// with a period and an allowance verifies; the allowance enforces nothing.
func TestVerifyPresentation_mintedPeriod(t *testing.T) {
	w := newWorld(t)
	e := w.ent(hostPaywall, "news:premium")
	e.Period = &forav1.EntitlementPeriod{Start: timestamppb.New(w.now.Add(-time.Hour)), End: timestamppb.New(e.ExpiresAt)}
	e.Quotas = []*forav1.Quota{{Metric: "accesses", Limit: 1}}
	res := w.verifyAt(w.now, w.mint(w.paywall, e))
	if c := res.Covering("premium"); c == nil || c.Period == nil {
		t.Fatalf("outcomes %v, want the minted entitlement to cover with its period", outcomes(res))
	}
}

// TestVerifyPresentation_lifetimeCap: an entitlement over the caller's lifetime
// cap is skipped alone. The lifetime runs from the earlier of iat and now, so
// an iat set in the future does not shorten it.
func TestVerifyPresentation_lifetimeCap(t *testing.T) {
	w := newWorld(t)
	long := w.mint(w.paywall, w.ent(hostPaywall, "news:premium"))
	short := w.ent(hostPaywall, "news:premium")
	short.ExpiresAt = w.now.Add(time.Hour)
	ahead := w.ent(hostPaywall, "news:premium")
	ahead.IssuedAt, ahead.ExpiresAt = w.now.Add(5*time.Hour), w.now.Add(10*time.Hour)
	check := w.direct(w.pack(vectorio.ExchangeHost, long, w.mint(w.paywall, short), w.mint(w.paywall, ahead)), premium(w))
	check.MaxEntitlementLifetime = 6 * time.Hour
	want := []helpers.CheckReason{helpers.ReasonOverLifetimeCap, "ok", helpers.ReasonOverLifetimeCap}
	if got := outcomes(w.verify(check)); !slices.Equal(got, want) {
		t.Errorf("outcomes = %v, want %v", got, want)
	}
}
