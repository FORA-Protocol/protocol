package helpers_test

import (
	"bytes"
	"slices"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestVerifyPresentation_entitlementKeys: the key comes from the issuer's
// entitlement key directory. An unknown kid, a revoked key and an unreadable
// directory each skip that issuer's entitlement, and another issuer's
// entitlement still counts.
func TestVerifyPresentation_entitlementKeys(t *testing.T) {
	w := newWorld(t)
	ownSite := w.mint(w.news, w.ent(hostNews, "*"))
	// A WBA request key used by mistake: the entitlement key directory does not
	// list it, so one lookup finds nothing.
	wrongKey := w.mint(w.agent, w.ent(hostPaywall, "news:premium"))
	res := w.verifyAt(w.now, wrongKey, ownSite)
	if got := outcomes(res); !slices.Equal(got, []helpers.CheckReason{helpers.ReasonUnknownKey, "ok"}) {
		t.Errorf("a WBA key signing an entitlement: %v", got)
	}
	if n := w.entitlementKeys.Lookups(stack.Host(t, hostPaywall)); n != 1 {
		t.Errorf("an unknown kid made %d lookups at the issuer, want 1", n)
	}

	fromPaywall := w.mint(w.paywall, w.ent(hostPaywall, "news:premium"))
	if !w.verifyAt(w.now, fromPaywall).Visible("premium") {
		t.Fatal("the entitlement does not count before its key is revoked")
	}
	w.entitlementKeys.Revoke(stack.Thumbprint(t, w.paywall))
	res = w.verifyAt(w.now, fromPaywall)
	if got := outcomes(res); !slices.Equal(got, []helpers.CheckReason{helpers.ReasonRevokedKey}) {
		t.Errorf("revoked key, verified again: %v", got)
	}
	if got := res.Denial("premium"); got != forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_INVALID {
		t.Errorf("Denial = %v, want ENTITLEMENT_INVALID", got)
	}
}

// TestVerifyPresentation_directoryUnavailable: an issuer whose directory cannot
// be read skips its entitlement as directory_unavailable, and a purchase is
// denied ENTITLEMENT_UNAVAILABLE, so the agent retries.
func TestVerifyPresentation_directoryUnavailable(t *testing.T) {
	w := newWorld(t)
	w.entitlementKeys.Down(stack.Host(t, hostPaywall))
	res := w.verifyAt(w.now, w.mint(w.paywall, w.ent(hostPaywall, "news:premium")))
	if got := outcomes(res); !slices.Equal(got, []helpers.CheckReason{helpers.ReasonDirectoryUnavailable}) {
		t.Errorf("issuer directory down: %v", got)
	}
	if got := res.Denial("premium"); got != forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_UNAVAILABLE {
		t.Errorf("Denial = %v, want ENTITLEMENT_UNAVAILABLE", got)
	}
}

// TestVerifyPresentation_keyWindow: a key used before its not_before is
// invalid, and an entitlement whose exp passes its key's not_after counts until
// not_after and is bounded by it, then is skipped.
func TestVerifyPresentation_keyWindow(t *testing.T) {
	w := newWorld(t)
	early, late := harness.Key(t, "paywall-early"), harness.Key(t, "paywall-late")
	w.entitlementKeys.List(t, stack.Host(t, hostPaywall), early, w.now.Add(time.Hour), w.now.Add(48*time.Hour))
	w.entitlementKeys.List(t, stack.Host(t, hostPaywall), late, w.now.Add(-time.Hour), w.now.Add(2*time.Hour))
	before := w.mint(early, w.ent(hostPaywall, "news:premium"))
	outlives := w.mint(late, w.ent(hostPaywall, "news:premium"))
	if got := outcomes(w.verifyAt(w.now, before)); !slices.Equal(got,
		[]helpers.CheckReason{helpers.ReasonKeyOutsideWindow}) {
		t.Errorf("a key before its not_before: %v", got)
	}
	c := w.verifyAt(w.now, outlives).Covering("premium")
	if c == nil || !c.ExpiresAt.Equal(w.now.Add(2*time.Hour)) {
		t.Errorf("covering = %+v, want a bound at the key's not_after", c)
	}
	if got := outcomes(w.verifyAt(w.now.Add(2*time.Hour), outlives)); !slices.Equal(got,
		[]helpers.CheckReason{helpers.ReasonKeyOutsideWindow}) {
		t.Errorf("at the key's not_after: %v", got)
	}
}

// TestVerifyPresentation_sharedAndPerAgentKeys: an issuer that signs with a
// shared key and one that signs with a key per agent verify alike, and the
// result carries what evidence needs.
func TestVerifyPresentation_sharedAndPerAgentKeys(t *testing.T) {
	w := newWorld(t)
	perAgent := harness.Key(t, "paywall-for-bot")
	w.entitlementKeys.List(t, stack.Host(t, hostPaywall), perAgent, w.now.Add(-year), w.now.Add(year))
	for name, key := range map[string]harness.KeyPair{"shared": w.paywall, "per agent": perAgent} {
		e := w.ent(hostPaywall, "news:premium")
		e.ID = "jti-" + name
		raw := w.mint(key, e)
		c := w.verifyAt(w.now, raw).Covering("premium")
		if c == nil || c.JWT != raw || c.Issuer != stack.Host(t, hostPaywall) ||
			c.Subject != stack.Host(t, harness.AgentHost) || c.ID != e.ID || !c.ExpiresAt.Equal(e.ExpiresAt) ||
			!bytes.Equal(c.IssuerKey, key.Public) {
			t.Errorf("%s key: covering = %+v", name, c)
		}
	}
}

// TestVerifyPresentation_holder: an entitlement whose sub is another agent is
// skipped by the holder check, and a purchase is denied ENTITLEMENT_WRONG_BUYER.
func TestVerifyPresentation_holder(t *testing.T) {
	w := newWorld(t)
	shared := w.ent(hostPaywall, "news:premium")
	shared.Subject = stack.Host(t, "other-agent.example")
	res := w.verifyAt(w.now, w.mint(w.paywall, shared))
	if got := outcomes(res); !slices.Equal(got, []helpers.CheckReason{helpers.ReasonHolderMismatch}) {
		t.Errorf("another agent's entitlement: %v", got)
	}
	if got := res.Denial("premium"); got != forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_WRONG_BUYER {
		t.Errorf("Denial = %v, want ENTITLEMENT_WRONG_BUYER", got)
	}
}

// TestVerifyPresentation_issuer: an issuer no gated term's site authorizes, or
// one this Exchange's operator blocks, is skipped before any key lookup.
func TestVerifyPresentation_issuer(t *testing.T) {
	w := newWorld(t)
	w.blocked[stack.Host(t, hostPaywall)] = true
	res := w.verifyAt(w.now, w.mint(w.other, w.ent(hostOther, "*")),
		w.mint(w.paywall, w.ent(hostPaywall, "news:premium")))
	if got := outcomes(res); !slices.Equal(got,
		[]helpers.CheckReason{helpers.ReasonIssuerNotListed, helpers.ReasonIssuerBlocked}) {
		t.Errorf("outcomes = %v", got)
	}
	other, paywall := stack.Host(t, hostOther), stack.Host(t, hostPaywall)
	if res.Entitlements[0].Issuer != other || res.Entitlements[1].Issuer != paywall {
		t.Errorf("issuers = %q, %q", res.Entitlements[0].Issuer, res.Entitlements[1].Issuer)
	}
	if a, b := w.entitlementKeys.Lookups(other), w.entitlementKeys.Lookups(paywall); a+b != 0 {
		t.Errorf("unauthorized issuers were looked up: other %d, paywall %d", a, b)
	}
	if got := res.Denial("premium"); got != forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_INVALID {
		t.Errorf("Denial = %v, want ENTITLEMENT_INVALID", got)
	}
}

// TestVerifyPresentation_denialNamesOwnItems: a failed entitlement denies only
// the items its issuer may issue for. news.example's directory is down, so its
// own item is ENTITLEMENT_UNAVAILABLE; music.example does not list news.example,
// and paywall.example's grant does not cover music:eu:de, so that item is
// ENTITLEMENT_INVALID.
func TestVerifyPresentation_denialNamesOwnItems(t *testing.T) {
	w := newWorld(t)
	w.entitlementKeys.Down(stack.Host(t, hostNews))
	news, music := w.term("news", hostNews, "news:premium"), w.term("music", hostMusic, "music:eu:de")
	res := w.verify(w.direct(w.pack(vectorio.ExchangeHost,
		w.mint(w.news, w.ent(hostNews, "*")), w.mint(w.paywall, w.ent(hostPaywall, "music:us"))), news, music))
	if got := res.Denial("news"); got != forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_UNAVAILABLE {
		t.Errorf("news item: %v, want ENTITLEMENT_UNAVAILABLE", got)
	}
	if got := res.Denial("music"); got != forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_INVALID {
		t.Errorf("music item: %v, want ENTITLEMENT_INVALID", got)
	}
}

// TestVerifyPresentation_malformedFromAuthorizedIssuer: a Format failure keeps
// its own reason, and the issuer it names is still read, so a malformed
// entitlement from an issuer that may issue for the term denies its item
// ENTITLEMENT_MALFORMED.
func TestVerifyPresentation_malformedFromAuthorizedIssuer(t *testing.T) {
	w := newWorld(t)
	noJti := w.craftEnt("", with(w.entClaims("news:premium"), "jti", nil), "")
	res := w.verifyAt(w.now, noJti)
	if got := res.Denial("premium"); got != forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_MALFORMED {
		t.Errorf("Denial = %v (outcomes %v), want ENTITLEMENT_MALFORMED", got, outcomes(res))
	}
}
