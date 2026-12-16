package helpers_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// atBroker is the check broker-one.example runs on d, which the agent sent it.
func (w *world) atBroker(d *forav1.Delegation) helpers.BrokerCheck {
	return helpers.BrokerCheck{
		Delegation: d, RequesterDomain: stack.Host(w.t, harness.AgentHost), Caller: stack.Host(w.t, harness.AgentHost),
		Self: stack.Host(w.t, hostBroker), AgentKeys: w.agentKeys, Now: w.now,
	}
}

// TestCheckPresentationAtBroker_passes: a presentation the agent addressed to
// this Broker passes, the check verifies no entitlement and applies no packing
// cap, and the result names each packed entitlement's unverified iss, the zero
// Host for one it cannot read.
func TestCheckPresentationAtBroker_passes(t *testing.T) {
	w := newWorld(t)
	forged := w.mint(harness.Key(t, "paywall-forger"), w.ent(hostPaywall, "news:premium"))
	ents := make([]string, 0, 7)
	ents = append(ents, forged, "not.a.token")
	for i := range 5 {
		ents = append(ents, w.mint(w.news, w.ent(hostNews, "news:"+string(rune('a'+i)))))
	}
	p := presentation(w, ents...)
	p.Audience, p.MaxPacked = stack.Host(t, hostBroker), len(ents)
	d, err := helpers.PackPresentation(p)
	if err != nil {
		t.Fatal(err)
	}
	issuers, err := helpers.CheckPresentationAtBroker(t.Context(), w.atBroker(d))
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	want := make([]helpers.Host, 0, 7)
	want = append(want, stack.Host(t, hostPaywall), helpers.Host{})
	for range 5 {
		want = append(want, stack.Host(t, hostNews))
	}
	if !slices.Equal(issuers, want) {
		t.Errorf("packed issuers = %q, want %q", issuers, want)
	}
	if w.entitlementKeys.Lookups(stack.Host(t, hostPaywall)) != 0 {
		t.Error("the Broker check looked up an entitlement key")
	}
}

// TestCheckPresentationAtBroker_refusals: the last JWT must name this Broker and
// be signed by the verified caller, iss must be Requester.domain, the signature
// and window must hold, and a delegation with links is refused. Each case
// changes one input of a check that passes.
func TestCheckPresentationAtBroker_refusals(t *testing.T) {
	w := newWorld(t)
	e := w.mint(w.paywall, w.ent(hostPaywall, "news:premium"))
	toBroker := w.pack(hostBroker, e)
	if _, err := helpers.CheckPresentationAtBroker(t.Context(), w.atBroker(toBroker)); err != nil {
		t.Fatalf("the unedited check: %v", err)
	}
	for _, c := range []struct {
		name string
		edit func(*helpers.BrokerCheck)
		want helpers.CheckReason
	}{
		{"a presentation for broker-one checked by broker-two", func(b *helpers.BrokerCheck) {
			b.Self = stack.Host(t, "broker-two.example")
		}, helpers.ReasonAudienceMismatch},
		{"a direct-call presentation through a Broker", func(b *helpers.BrokerCheck) {
			b.Delegation = w.pack(vectorio.ExchangeHost, e)
		}, helpers.ReasonAudienceMismatch},
		{"a verified caller other than the presentation's iss", func(b *helpers.BrokerCheck) {
			b.Caller = stack.Host(t, "thief.example")
		}, helpers.ReasonAudienceMismatch},
		{"iss other than Requester.domain", func(b *helpers.BrokerCheck) {
			b.RequesterDomain = stack.Host(t, "bot2.example")
		}, helpers.ReasonAgentMismatch},
		{
			"a passed window", func(b *helpers.BrokerCheck) { b.Now = w.now.Add(360 * time.Second) },
			helpers.ReasonExpired,
		},
		{"one link", func(b *helpers.BrokerCheck) {
			b.Delegation = &forav1.Delegation{Presentation: toBroker.GetPresentation(), Links: []string{"a.b.c"}}
		}, helpers.ReasonLinksUnsupported},
		{"a delegation over 32768 bytes", func(b *helpers.BrokerCheck) {
			b.Delegation = &forav1.Delegation{Presentation: strings.Repeat("a", 32765)}
		}, helpers.ReasonDelegationTooLarge},
		{"one entitlement twice", func(b *helpers.BrokerCheck) {
			b.Delegation = w.craft("", with(with(w.presClaims(e, e), "aud", hostBroker), "jti", "p2"), "")
		}, helpers.ReasonDuplicateEntitlement},
	} {
		t.Run(c.name, func(t *testing.T) {
			check := w.atBroker(toBroker)
			c.edit(&check)
			issuers, err := helpers.CheckPresentationAtBroker(t.Context(), check)
			if issuers != nil {
				t.Errorf("a refused presentation returned issuers %q", issuers)
			}
			_ = stack.Refused(t, err, string(c.want))
		})
	}
}

// TestCheckExecutionHolder: the covering entitlement's sub must be
// Requester.domain and the acceptance key listed in that host's WBA directory;
// any listed key works.
func TestCheckExecutionHolder(t *testing.T) {
	w := newWorld(t)
	second := harness.Key(t, "bot-second")
	w.agentKeys.List(t, stack.Host(t, harness.AgentHost), second, w.now.Add(-year), w.now.Add(year))
	broker := harness.Key(t, hostBroker)
	w.agentKeys.List(t, stack.Host(t, hostBroker), broker, w.now.Add(-year), w.now.Add(year))
	covering := w.verifyAt(w.now, w.mint(w.paywall, w.ent(hostPaywall, "news:premium"))).Covering("premium")
	if covering == nil {
		t.Fatal("no covering entitlement to check")
	}
	for _, c := range []struct {
		name      string
		requester string
		key       harness.KeyPair
		want      helpers.CheckReason
	}{
		{"the agent's key", harness.AgentHost, w.agent, ""},
		{"a second listed key", harness.AgentHost, second, ""},
		{"a Broker buying for the agent with its own listed key", hostBroker, broker, helpers.ReasonHolderMismatch},
		{"a key the directory does not list", harness.AgentHost, harness.Key(t, "bot-unlisted"), helpers.ReasonUnknownKey},
	} {
		err := helpers.CheckExecutionHolder(t.Context(), helpers.ExecutionCheck{
			Entitlement: covering, RequesterDomain: stack.Host(t, c.requester), AcceptanceKey: c.key.Public,
			AgentKeys: w.agentKeys, Now: w.now,
		})
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		_ = stack.Refused(t, err, string(c.want))
	}
}

// TestCheckExecutionHolder_zeroHosts: an entitlement and a Requester.domain that
// both name no party are refused as a holder mismatch and never reach the key
// source.
func TestCheckExecutionHolder_zeroHosts(t *testing.T) {
	w := newWorld(t)
	err := helpers.CheckExecutionHolder(t.Context(), helpers.ExecutionCheck{
		Entitlement: &helpers.VerifiedEntitlement{}, AcceptanceKey: w.agent.Public, AgentKeys: w.agentKeys, Now: w.now,
	})
	_ = stack.Refused(t, err, string(helpers.ReasonHolderMismatch))
	if n := w.agentKeys.Lookups(helpers.Host{}); n != 0 {
		t.Errorf("the key source was asked about the zero host %d times", n)
	}
}

// TestCheckReceivedEntitlement: the agent keeps an entitlement whose iss is the
// publisher or a listed contributor, whatever host served it, signed by that
// issuer and naming the agent; it drops any other with the reason.
func TestCheckReceivedEntitlement(t *testing.T) {
	w := newWorld(t)
	second := harness.Key(t, "second-vendor.example")
	w.entitlementKeys.List(t, stack.Host(t, "second-vendor.example"), second, w.now.Add(-year), w.now.Add(year))
	receipt := helpers.ReceiptCheck{
		Self: stack.Host(t, harness.AgentHost), Publisher: stack.Host(t, hostNews),
		Manifest: stack.PublisherManifest("", hostPaywall, "Second-Vendor.Example"), Keys: w.entitlementKeys, Now: w.now,
	}
	forOther := w.ent(hostPaywall, "news:premium")
	forOther.Subject = stack.Host(t, "other-agent.example")
	forger := harness.Key(t, "paywall-forger")
	for _, c := range []struct {
		name string
		jwt  string
		want helpers.CheckReason
	}{
		{"a listed contributor", w.mint(w.paywall, w.ent(hostPaywall, "news:premium")), ""},
		{"a second listed contributor", w.mint(second, w.ent("second-vendor.example", "news:premium")), ""},
		{"the publisher itself", w.mint(w.news, w.ent(hostNews, "*")), ""},
		{"an unlisted issuer", w.mint(w.other, w.ent(hostOther, "*")), helpers.ReasonIssuerNotListed},
		{"another agent's entitlement", w.mint(w.paywall, forOther), helpers.ReasonHolderMismatch},
		{"a forged signature", w.craftEntBy(forger, header(helpers.EntitlementTokenType, stack.Thumbprint(t, w.paywall), ""),
			w.entClaims("news:premium"), ""), helpers.ReasonBadSignature},
		{"an unlisted key", w.mint(forger, w.ent(hostPaywall, "news:premium")), helpers.ReasonUnknownKey},
		{"a token over 32768 bytes", w.craftEnt("", with(w.entClaims("news:premium"), "plan", strings.Repeat("p", 32768)),
			""), helpers.ReasonMalformedEntitlement},
	} {
		v, err := helpers.CheckReceivedEntitlement(t.Context(), c.jwt, receipt)
		if c.want == "" {
			if err != nil || v == nil || v.JWT != c.jwt {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		_ = stack.Refused(t, err, string(c.want))
	}
}
