package helpers_test

import (
	"strings"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestVerifyPresentation_recipient: the presentation counts where its aud names
// the caller, or this Exchange on the agent's own call, and nowhere else.
func TestVerifyPresentation_recipient(t *testing.T) {
	w := newWorld(t)
	e := w.mint(w.paywall, w.ent(hostPaywall, "news:premium"))
	for _, c := range []struct {
		name, aud, caller string
		want              helpers.CheckReason
	}{
		{"aud the Exchange on the agent's own call", vectorio.ExchangeHost, harness.AgentHost, ""},
		{"aud the Broker that signed the request", hostBroker, hostBroker, ""},
		{"aud the Exchange on a request a Broker signed", vectorio.ExchangeHost, hostBroker, helpers.ReasonAudienceMismatch},
		{"aud one Broker on a request another signed", hostBroker, "broker-two.example", helpers.ReasonAudienceMismatch},
		{"a live presentation sent by a thief", hostBroker, "thief.example", helpers.ReasonAudienceMismatch},
		{"aud a Broker on the agent's own call", hostBroker, harness.AgentHost, helpers.ReasonAudienceMismatch},
		{"aud in another letter case", "Exchange.Example", harness.AgentHost, ""},
	} {
		check := w.direct(w.pack(c.aud, e), premium(w))
		check.Caller = stack.Host(t, c.caller)
		if res := w.verify(check); res.Reason != c.want {
			t.Errorf("%s: Reason = %q, want %q", c.name, res.Reason, c.want)
		}
	}
}

// TestVerifyPresentation_agent: iss must be Requester.domain under the one host
// rule, its key listed in that host's WBA directory, and its signature valid.
func TestVerifyPresentation_agent(t *testing.T) {
	w := newWorld(t)
	e := w.mint(w.paywall, w.ent(hostPaywall, "news:premium"))
	d := w.pack(vectorio.ExchangeHost, e)
	for _, c := range []struct {
		name              string
		requester, caller string
		want              helpers.CheckReason
	}{
		// The thief replays the agent's presentation on its own call: aud names the
		// Exchange, but the thief, not the presentation's iss, is the caller.
		{"another agent's call", harness.AgentHost, "thief.example", helpers.ReasonAudienceMismatch},
		{"iss not Requester.domain", "bot2.example", harness.AgentHost, helpers.ReasonAgentMismatch},
		{
			"Requester.domain in another letter case", capitalized(harness.AgentHost),
			strings.ToUpper(harness.AgentHost), "",
		},
	} {
		check := w.direct(d, premium(w))
		check.RequesterDomain, check.Caller = stack.Host(t, c.requester), stack.Host(t, c.caller)
		if res := w.verify(check); res.Reason != c.want {
			t.Errorf("%s: Reason = %q, want %q", c.name, res.Reason, c.want)
		}
	}
	iss, aud := capitalized(harness.AgentHost)+":443", capitalized(vectorio.ExchangeHost)
	spelled := w.craft("", with(with(w.presClaims(e), "iss", iss), "aud", aud), "")
	if res := w.verify(w.direct(spelled, premium(w))); res.Reason != "" {
		t.Errorf("iss %s, aud %s on the wire: Reason = %q", iss, aud, res.Reason)
	}
	// Signed by a key the directory does not list, under the listed key's kid.
	forged := &forav1.Delegation{Presentation: harness.SignCompactRaw(harness.Key(t, "forger").Private,
		header(helpers.PresentationTokenType, stack.Thumbprint(t, w.agent), ""), claimsJSON(t, w.presClaims(e), ""))}
	if res := w.verify(w.direct(forged, premium(w))); res.Reason != helpers.ReasonBadSignature {
		t.Errorf("bad signature: Reason = %q", res.Reason)
	}
	unlisted := presentation(w, e)
	unlisted.Key = harness.Key(t, "bot-unlisted").Private
	ud, err := helpers.PackPresentation(unlisted)
	if err != nil {
		t.Fatal(err)
	}
	if res := w.verify(w.direct(ud, premium(w))); res.Reason != helpers.ReasonUnknownKey {
		t.Errorf("unlisted key: Reason = %q", res.Reason)
	}
}

// TestVerifyPresentation_agentKeys: a second listed key presents the same
// entitlements, a named recipient may reuse a presentation inside its window,
// and a revoked key and an unreadable directory ignore the delegation.
func TestVerifyPresentation_agentKeys(t *testing.T) {
	w := newWorld(t)
	e := w.mint(w.paywall, w.ent(hostPaywall, "news:premium"))
	rotated := harness.Key(t, "bot-rotated")
	w.agentKeys.List(t, stack.Host(t, harness.AgentHost), rotated, w.now.Add(-year), w.now.Add(year))
	p := presentation(w, e)
	p.Key = rotated.Private
	rd, err := helpers.PackPresentation(p)
	if err != nil {
		t.Fatal(err)
	}
	if res := w.verify(w.direct(rd, premium(w))); !res.Visible("premium") {
		t.Errorf("a second listed key: Reason %q, entitlements %v", res.Reason, outcomes(res))
	}
	d := w.pack(vectorio.ExchangeHost, e)
	for i := range 2 {
		if res := w.verify(w.direct(d, premium(w))); !res.Visible("premium") {
			t.Errorf("use %d of one presentation inside its window: Reason %q", i+1, res.Reason)
		}
	}
	w.agentKeys.Revoke(stack.Thumbprint(t, w.agent))
	if res := w.verify(w.direct(d, premium(w))); res.Reason != helpers.ReasonRevokedKey {
		t.Errorf("revoked agent key: Reason = %q", res.Reason)
	}
	w.agentKeys.Down(stack.Host(t, harness.AgentHost))
	if res := w.verify(w.direct(d, premium(w))); res.Reason != helpers.ReasonDirectoryUnavailable {
		t.Errorf("agent directory down: Reason = %q", res.Reason)
	}
}

// TestVerifyPresentation_callerFromSignedRequest: the caller is read off a real
// signed request with OutermostSigner and SignerHost. On the agent's own call
// a presentation addressed to the Exchange counts; on the same request
// forwarded and signed again by the Broker it counts only when aud names the
// Broker.
func TestVerifyPresentation_callerFromSignedRequest(t *testing.T) {
	w := newWorld(t)
	e := w.mint(w.paywall, w.ent(hostPaywall, "news:premium"))
	agentHop, brokerHop := newHop(t, "bot.v1", "https://"+harness.AgentHost), newHop(t, "b.v1", "https://"+hostBroker)
	for _, c := range []struct {
		name string
		hops []hop
		aud  string
		want helpers.CheckReason
	}{
		{"the agent's own call, aud the Exchange", []hop{agentHop}, vectorio.ExchangeHost, ""},
		{"forwarded by the Broker, aud the Broker", []hop{agentHop, brokerHop}, hostBroker, ""},
		{
			"forwarded by the Broker, aud the Exchange",
			[]hop{agentHop, brokerHop},
			vectorio.ExchangeHost,
			helpers.ReasonAudienceMismatch,
		},
	} {
		v, ok := callerOf(t, true, c.hops...)
		caller, err := v.SignerHost()
		if !ok || err != nil {
			t.Fatalf("%s: caller ok %v, err %v", c.name, ok, err)
		}
		check := w.direct(w.pack(c.aud, e), premium(w))
		check.Caller = caller
		if res := w.verify(check); res.Reason != c.want {
			t.Errorf("%s: caller %q, Reason %q, want %q", c.name, caller, res.Reason, c.want)
		}
	}
}
