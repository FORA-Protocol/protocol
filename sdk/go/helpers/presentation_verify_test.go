package helpers_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestVerifyPresentation_size: a delegation over 32768 bytes serialized is
// INVALID_ARGUMENT for the whole request, before any parse or fetch; one of
// exactly 32768 bytes is parsed.
func TestVerifyPresentation_size(t *testing.T) {
	w := newWorld(t)
	at := &forav1.Delegation{Presentation: strings.Repeat("a", 32764)} // 1 tag + 3 length + 32764
	if res := w.verify(w.direct(at, premium(w))); res.Reason != helpers.ReasonMalformedPresentation {
		t.Errorf("a 32768-byte delegation: Reason = %q, want it parsed and refused as malformed", res.Reason)
	}
	over := &forav1.Delegation{Presentation: strings.Repeat("a", 32765)}
	_, err := helpers.VerifyPresentation(t.Context(), w.direct(over, premium(w)))
	_ = stack.Refused(t, err, string(helpers.ReasonDelegationTooLarge))
	if n := w.agentKeys.Lookups(stack.Host(t, harness.AgentHost)); n != 0 {
		t.Errorf("an oversized delegation made %d key lookups", n)
	}
}

// TestVerifyPresentation_noGatedTerm: with only public candidate terms nothing
// is checked beyond size and nothing is fetched, and the public term is visible.
func TestVerifyPresentation_noGatedTerm(t *testing.T) {
	w := newWorld(t)
	res := w.verify(w.direct(&forav1.Delegation{Presentation: "not a token"}, w.term("free", hostNews)))
	if res.Checked || res.Reason != "" || !res.Visible("free") {
		t.Errorf("Checked %v, Reason %q, Visible %v", res.Checked, res.Reason, res.Visible("free"))
	}
	if w.agentKeys.Lookups(stack.Host(t, harness.AgentHost)) != 0 {
		t.Error("a request with no gated term looked up a key")
	}
}

// TestVerifyPresentation_absent: no delegation, a delegation without a
// presentation, and one with links are each reported apart, hide the gated
// term, and deny it with DELEGATION_INVALID.
func TestVerifyPresentation_absent(t *testing.T) {
	w := newWorld(t)
	good := w.pack(vectorio.ExchangeHost, w.mint(w.paywall, w.ent(hostPaywall, "news:premium")))
	if res := w.verify(w.direct(good, premium(w))); !res.Visible("premium") {
		t.Fatalf("the unedited delegation: Reason %q, want the term visible", res.Reason)
	}
	linked := &forav1.Delegation{Presentation: good.GetPresentation(), Links: []string{"a.b.c"}}
	for _, c := range []struct {
		name string
		d    *forav1.Delegation
		want helpers.CheckReason
	}{
		{"no delegation", nil, helpers.ReasonNoDelegation},
		{"no presentation", &forav1.Delegation{}, helpers.ReasonNoPresentation},
		{"only deprecated fields", &forav1.Delegation{Token: []byte("x")}, helpers.ReasonNoPresentation},
		{"one link", linked, helpers.ReasonLinksUnsupported},
	} {
		res := w.verify(w.direct(c.d, premium(w)))
		if res.Reason != c.want || res.Visible("premium") ||
			res.Denial("premium") != forav1.DenialReason_DENIAL_REASON_DELEGATION_INVALID {
			t.Errorf("%s: Reason %q, Visible %v, Denial %v", c.name, res.Reason, res.Visible("premium"),
				res.Denial("premium"))
		}
	}
}

// TestVerifyPresentation_format: each Format failure of the presentation ignores
// the delegation, before the agent's key is looked up. Each case breaks one
// rule of a presentation that otherwise verifies.
func TestVerifyPresentation_format(t *testing.T) {
	w := newWorld(t)
	e := w.mint(w.paywall, w.ent(hostPaywall, "news:premium"))
	base := w.presClaims(e)
	if res := w.verify(w.direct(w.craft("", base, ""), premium(w))); !res.Visible("premium") {
		t.Fatalf("the unedited presentation: Reason %q, want the term visible", res.Reason)
	}
	six := []string{e, e + "1", e + "2", e + "3", e + "4", e + "5"}
	now := w.now.Unix()
	malformed := helpers.ReasonMalformedPresentation
	for _, c := range []struct {
		name, hdr, extra string
		claims           map[string]any
		want             helpers.CheckReason
	}{
		{"aud is an array of one", "", "", with(base, "aud", []string{vectorio.ExchangeHost}), malformed},
		{"aud is a URL", "", "", with(base, "aud", vectorio.ExchangeURL), malformed},
		{"iss with a trailing dot", "", "", with(base, "iss", harness.AgentHost+"."), malformed},
		{"an extra claim foo", "", "", with(base, "foo", "bar"), malformed},
		{"nbf", "", "", with(base, "nbf", now), malformed},
		{"sub", "", "", with(base, "sub", harness.AgentHost), malformed},
		{"scope", "", "", with(base, "scope", "news:premium"), malformed},
		{"no jti", "", "", with(base, "jti", nil), malformed},
		{"no fora_ent", "", "", with(base, "fora_ent", nil), malformed},
		{"fora_ent is null", "", `"fora_ent":null`, with(base, "fora_ent", nil), malformed},
		{"exp is a string", "", "", with(base, "exp", fmt.Sprint(now+300)), malformed},
		{"two iss members", "", `"iss":"` + harness.AgentHost + `"`, base, malformed},
		{"a crit header", `"crit":["exp"]`, "", base, malformed},
		{"a b64 header", `"b64":false`, "", base, malformed},
		{
			"a jwk header", `"jwk":{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`, "", base,
			malformed,
		},
		{"a jku header", `"jku":"` + harness.AgentDirectory + `/keys"`, "", base, malformed},
		{"an x5u header", `"x5u":"` + harness.AgentDirectory + `/cert"`, "", base, malformed},
		{"two alg members", `"alg":"EdDSA"`, "", base, malformed},
		{"iat 6 seconds ahead", "", "", with(with(base, "iat", now+6), "exp", now+306), malformed},
		{"exp - iat of 301", "", "", with(base, "exp", now+301), malformed},
		{"exp before iat", "", "", with(base, "exp", now-1), malformed},
		{"6 entitlements under a cap of 5", "", "", with(base, "fora_ent", six), helpers.ReasonTooManyEntitlements},
		{"one entitlement twice", "", "", with(base, "fora_ent", []string{e, e}), helpers.ReasonDuplicateEntitlement},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := w.agentKeys.Lookups(stack.Host(t, harness.AgentHost))
			res := w.verify(w.direct(w.craft(c.hdr, c.claims, c.extra), premium(w)))
			if res.Reason != c.want {
				t.Fatalf("Reason = %q, want %q", res.Reason, c.want)
			}
			if w.agentKeys.Lookups(stack.Host(t, harness.AgentHost)) != before {
				t.Error("a malformed presentation looked up the agent's key")
			}
		})
	}
}

// TestVerifyPresentation_window: iat 5 seconds ahead and exp - iat of 0 and of
// 300 are accepted, compared exactly, and exp gets 60 seconds of leeway against
// the clock.
func TestVerifyPresentation_window(t *testing.T) {
	w := newWorld(t)
	base := w.presClaims(w.mint(w.paywall, w.ent(hostPaywall, "news:premium")))
	now := w.now.Unix()
	for _, c := range []struct {
		name   string
		claims map[string]any
		after  time.Duration
		want   helpers.CheckReason
	}{
		{"iat 5 seconds ahead", with(with(base, "iat", now+5), "exp", now+305), 0, ""},
		{"exp - iat of 300", base, 0, ""},
		{"exp - iat of 0", with(base, "exp", now), 0, ""},
		{"59 seconds past exp", base, 359 * time.Second, ""},
		{"60 seconds past exp", base, 360 * time.Second, helpers.ReasonExpired},
	} {
		check := w.direct(w.craft("", c.claims, ""), premium(w))
		check.Now = w.now.Add(c.after)
		if res := w.verify(check); res.Reason != c.want {
			t.Errorf("%s: Reason = %q, want %q", c.name, res.Reason, c.want)
		}
	}
}

// TestVerifyPresentation_tokenTypes: an entitlement or a link offered as the
// presentation ignores the delegation, and so do alg none, HS256, no kid, and a
// token that is not canonical base64url. typ is compared case-insensitively,
// with application/ implied, and alg Ed25519 verifies like EdDSA.
func TestVerifyPresentation_tokenTypes(t *testing.T) {
	w := newWorld(t)
	payload := claimsJSON(t, w.presClaims(), "")
	kid := stack.Thumbprint(t, w.agent)
	for _, c := range []struct {
		name, hdr string
		want      helpers.CheckReason
	}{
		{"an entitlement's typ", header(helpers.EntitlementTokenType, kid, ""), helpers.ReasonMalformedPresentation},
		{"a link's typ", header("fora-link+jwt", kid, ""), helpers.ReasonMalformedPresentation},
		{
			"alg none", fmt.Sprintf(`{"alg":"none","typ":"fora-presentation+jwt","kid":%q}`, kid),
			helpers.ReasonMalformedPresentation,
		},
		{
			"alg HS256", fmt.Sprintf(`{"alg":"HS256","typ":"fora-presentation+jwt","kid":%q}`, kid),
			helpers.ReasonMalformedPresentation,
		},
		{"no kid", `{"alg":"EdDSA","typ":"fora-presentation+jwt"}`, helpers.ReasonMalformedPresentation},
		{
			"a kid of another key", header(helpers.PresentationTokenType, stack.Thumbprint(t, w.paywall), ""),
			helpers.ReasonUnknownKey,
		},
		{"typ in another case", header("FORA-Presentation+JWT", kid, ""), ""},
		{"typ with application/", header("application/fora-presentation+jwt", kid, ""), ""},
		{"alg Ed25519", fmt.Sprintf(`{"alg":"Ed25519","typ":"fora-presentation+jwt","kid":%q}`, kid), ""},
	} {
		d := &forav1.Delegation{Presentation: harness.SignCompactRaw(w.agent.Private, c.hdr, payload)}
		if res := w.verify(w.direct(d, premium(w))); res.Reason != c.want {
			t.Errorf("%s: Reason = %q, want %q", c.name, res.Reason, c.want)
		}
	}
	good := w.pack(vectorio.ExchangeHost).GetPresentation()
	dot := strings.Index(good, ".")
	for name, raw := range map[string]string{
		"base64url padding":           good + "==",
		"a line feed in a segment":    good[:dot+5] + "\n" + good[dot+5:],
		"a carriage return":           good[:dot+5] + "\r" + good[dot+5:],
		"a fourth segment":            good + ".e30",
		"standard base64 in a header": "+" + good[1:],
	} {
		if res := w.verify(w.direct(&forav1.Delegation{Presentation: raw}, premium(w))); res.Reason !=
			helpers.ReasonMalformedPresentation {
			t.Errorf("%s: Reason = %q", name, res.Reason)
		}
	}
}

// TestVerifyPresentation_emptyEntitlements: an empty fora_ent unlocks nothing
// and is not an error; a purchase is denied with ENTITLEMENT_MISSING.
func TestVerifyPresentation_emptyEntitlements(t *testing.T) {
	w := newWorld(t)
	res := w.verify(w.direct(w.pack(vectorio.ExchangeHost), premium(w)))
	if res.Reason != "" || len(res.Entitlements) != 0 || res.Visible("premium") {
		t.Fatalf("Reason %q, %d entitlements, Visible %v", res.Reason, len(res.Entitlements), res.Visible("premium"))
	}
	if got := res.Denial("premium"); got != forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_MISSING {
		t.Errorf("Denial = %v, want ENTITLEMENT_MISSING", got)
	}
}
