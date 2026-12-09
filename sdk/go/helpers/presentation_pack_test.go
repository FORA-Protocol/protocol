package helpers_test

import (
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestPackPresentation_claims: the presentation is a compact JWS with typ
// fora-presentation+jwt, alg EdDSA, the agent's kid, iss Requester.domain, one
// aud string, iat at signing, exp 300 seconds later, and fora_ent. No nbf, sub
// or scope, and the delegation carries no links.
func TestPackPresentation_claims(t *testing.T) {
	w := newWorld(t)
	d := w.pack(vectorio.ExchangeHost, w.mint(w.paywall, w.ent(hostPaywall, "news:premium")))
	if len(d.GetLinks()) != 0 {
		t.Errorf("links = %v, want none", d.GetLinks())
	}
	wantHeader(t, d.GetPresentation(), helpers.PresentationTokenType, w.agent)
	_, claims := segments(t, d.GetPresentation())
	wantMembers(t, "claims", claims, "iss", "aud", "iat", "exp", "jti", "fora_ent")
	if string(claims["iss"]) != strconv.Quote(harness.AgentHost) ||
		string(claims["aud"]) != strconv.Quote(vectorio.ExchangeHost) {
		t.Errorf("iss %s, aud %s", claims["iss"], claims["aud"])
	}
	var iat, exp int64
	if json.Unmarshal(claims["iat"], &iat) != nil || json.Unmarshal(claims["exp"], &exp) != nil ||
		iat != w.now.Unix() || exp-iat != 300 {
		t.Errorf("iat %s, exp %s; want %d and 300 seconds later", claims["iat"], claims["exp"], w.now.Unix())
	}
}

// TestPackPresentation_entitlements: fora_ent holds the entitlements' exact
// bytes in the caller's order, and two presentations of the same entitlements
// carry their own jti and byte-identical fora_ent. A Lifetime shortens exp.
func TestPackPresentation_entitlements(t *testing.T) {
	w := newWorld(t)
	second := w.mint(w.news, w.ent(hostNews, "*"))
	first := w.mint(w.paywall, w.ent(hostPaywall, "news:premium"))
	_, a := segments(t, w.pack(vectorio.ExchangeHost, first, second).GetPresentation())
	_, b := segments(t, w.pack(vectorio.ExchangeHost, first, second).GetPresentation())
	var packed []string
	if err := json.Unmarshal(a["fora_ent"], &packed); err != nil ||
		len(packed) != 2 || packed[0] != first || packed[1] != second {
		t.Errorf("fora_ent does not hold the entitlements as given, in order")
	}
	if string(a["jti"]) == string(b["jti"]) {
		t.Errorf("two presentations share jti %s", a["jti"])
	}
	if string(a["fora_ent"]) != string(b["fora_ent"]) {
		t.Errorf("fora_ent differs: %s and %s", a["fora_ent"], b["fora_ent"])
	}
	short := presentation(w, first)
	short.Lifetime = 30 * time.Second
	d, err := helpers.PackPresentation(short)
	if err != nil {
		t.Fatal(err)
	}
	if _, c := segments(t, d.GetPresentation()); string(c["exp"]) != fmt.Sprint(w.now.Add(30*time.Second).Unix()) {
		t.Errorf("exp %s, want 30 seconds after iat", c["exp"])
	}
}

// TestMaxPackedEntitlements: an Exchange's fora.json without
// max_packed_entitlements, or with one below 1, means a cap of 5.
func TestMaxPackedEntitlements(t *testing.T) {
	if got := helpers.MaxPackedEntitlements(&forav1.WellKnownManifest{}); got != 5 {
		t.Errorf("absent cap = %d, want 5", got)
	}
	if got := helpers.MaxPackedEntitlements(&forav1.WellKnownManifest{MaxPackedEntitlements: proto.Int32(3)}); got != 3 {
		t.Errorf("published cap 3 = %d", got)
	}
	if got := helpers.MaxPackedEntitlements(&forav1.WellKnownManifest{MaxPackedEntitlements: proto.Int32(0)}); got != 5 {
		t.Errorf("published cap 0 = %d, want 5", got)
	}
}

// TestPackPresentation_refusals: more entitlements than the cap, one twice, or a
// delegation over 32768 bytes is refused; the helper never trims. Each case
// breaks one rule.
func TestPackPresentation_refusals(t *testing.T) {
	w := newWorld(t)
	six := make([]string, 6)
	for i := range six {
		six[i] = w.mint(w.paywall, w.ent(hostPaywall, "news:premium"))
	}
	big := w.mint(w.paywall, w.ent(hostPaywall, bigScopes()...))
	for _, c := range []struct {
		name string
		edit func(*helpers.Presentation)
		want helpers.CheckReason
	}{
		{
			"6 entitlements under the default cap of 5", func(p *helpers.Presentation) { p.Entitlements = six },
			helpers.ReasonTooManyEntitlements,
		},
		{"3 entitlements under a cap of 2", func(p *helpers.Presentation) {
			p.Entitlements, p.MaxPacked = six[:3], 2
		}, helpers.ReasonTooManyEntitlements},
		{"6 entitlements under a negative cap, which means 5", func(p *helpers.Presentation) {
			p.Entitlements, p.MaxPacked = six, -1
		}, helpers.ReasonTooManyEntitlements},
		{
			"one entitlement twice", func(p *helpers.Presentation) { p.Entitlements = []string{six[0], six[0]} },
			helpers.ReasonDuplicateEntitlement,
		},
		{
			"an empty entitlement", func(p *helpers.Presentation) { p.Entitlements = []string{""} },
			helpers.ReasonInvalidInput,
		},
		{"a delegation over 32768 bytes", func(p *helpers.Presentation) {
			p.Entitlements = []string{big, big + "x", big + "y"}
		}, helpers.ReasonDelegationTooLarge},
		{"no aud", func(p *helpers.Presentation) { p.Audience = helpers.Host{} }, helpers.ReasonInvalidInput},
		{"no agent", func(p *helpers.Presentation) { p.Agent = helpers.Host{} }, helpers.ReasonInvalidInput},
		{"no key", func(p *helpers.Presentation) { p.Key = nil }, helpers.ReasonInvalidInput},
		{
			"a key that is not Ed25519", func(p *helpers.Presentation) { p.Key = p256Signer(t) },
			helpers.ReasonInvalidInput,
		},
		{
			"a lifetime over 300 seconds", func(p *helpers.Presentation) { p.Lifetime = 301 * time.Second },
			helpers.ReasonInvalidInput,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := presentation(w, six[0])
			c.edit(&p)
			d, err := helpers.PackPresentation(p)
			if d != nil {
				t.Error("a refused pack returned a delegation")
			}
			_ = stack.Refused(t, err, string(c.want))
		})
	}
}

// bigScopes is 64 distinct scopes of 160 characters: one entitlement of about
// 14 KB, so three of them pass the delegation limit.
func bigScopes() []string {
	out := make([]string, 64)
	for i := range out {
		out[i] = fmt.Sprintf("s:%0158d", i)
	}
	return out
}
