package helpers_test

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestVerifyPresentation_workedExample is the profile's example of one issuer
// for two sites: news.example and music.example both list paywall.example, and
// neither lists the other or other.example. The agent holds three entitlements:
// paywall.example with "news:* music:eu:*", news.example with "*", and
// other.example with "*".
func TestVerifyPresentation_workedExample(t *testing.T) {
	w := newWorld(t)
	fromPaywall := w.mint(w.paywall, w.ent(hostPaywall, "news:*", "music:eu:*"))
	fromNews := w.mint(w.news, w.ent(hostNews, "*"))
	fromOther := w.mint(w.other, w.ent(hostOther, "*"))
	daily, de, us := w.term("daily", hostNews, "news:daily"), w.term("de", hostMusic, "music:eu:de"),
		w.term("us", hostMusic, "music:us")
	res := w.verify(w.direct(w.pack(vectorio.ExchangeHost, fromNews, fromPaywall, fromOther), daily, de, us))
	for _, c := range []struct {
		term string
		want string
	}{
		{"daily", fromNews}, // the first covering entitlement in presentation order
		{"de", fromPaywall}, // news.example's "*" does not reach music.example
		{"us", ""},          // nothing covers music:us
	} {
		got := ""
		if v := res.Covering(c.term); v != nil {
			got = v.JWT
		}
		if got != c.want {
			t.Errorf("term %s: covering %q, want %q", c.term, got, c.want)
		}
	}
	if w.entitlementKeys.Lookups(stack.Host(t, hostPaywall)) == 0 {
		t.Fatal("paywall.example's key was never looked up")
	}
	if w.entitlementKeys.Lookups(stack.Host(t, hostOther)) != 0 {
		t.Error("other.example's key was looked up")
	}
}

// TestVerifyPresentation_issuerReach: an entitlement from a site's own host
// reaches only the sites that are it or list it, and is not looked up for a
// term on another site. One grant from an issuer two sites list covers both.
func TestVerifyPresentation_issuerReach(t *testing.T) {
	w := newWorld(t)
	res := w.verify(w.direct(w.pack(vectorio.ExchangeHost, w.mint(w.news, w.ent(hostNews, "*"))),
		w.term("de", hostMusic, "music:eu:de")))
	if res.Visible("de") || res.Entitlements[0].Reason != helpers.ReasonIssuerNotListed {
		t.Errorf("news.example's entitlement on music.example: %v", outcomes(res))
	}
	if w.entitlementKeys.Lookups(stack.Host(t, hostNews)) != 0 {
		t.Error("news.example's key was looked up for a site that does not list it")
	}
	both := w.verify(w.direct(w.pack(vectorio.ExchangeHost, w.mint(w.paywall, w.ent(hostPaywall, "s:premium"))),
		w.term("n", hostNews, "s:premium"), w.term("m", hostMusic, "s:premium")))
	if !both.Visible("n") || !both.Visible("m") {
		t.Errorf("one s:premium grant over two sites: n %v, m %v", both.Visible("n"), both.Visible("m"))
	}
}

// TestVerifyPresentation_coveringOrder: a term's scopes are alternatives, and the
// covering entitlement is the first in presentation order that covers any one
// of them.
func TestVerifyPresentation_coveringOrder(t *testing.T) {
	w := newWorld(t)
	premiumOnly := w.mint(w.paywall, w.ent(hostPaywall, "s:premium"))
	deOnly := w.mint(w.paywall, w.ent(hostPaywall, "s:eu:de"))
	again := w.mint(w.paywall, w.ent(hostPaywall, "s:premium"))
	two := w.term("two", hostNews, "s:premium", "s:eu:de")
	for _, c := range []struct {
		name string
		ents []string
		want string
	}{
		{"one entitlement covering one of two scopes", []string{deOnly}, deOnly},
		{"two entitlements each covering one scope", []string{premiumOnly, deOnly}, premiumOnly},
		{"two entitlements covering the same scope", []string{again, premiumOnly}, again},
	} {
		res := w.verify(w.direct(w.pack(vectorio.ExchangeHost, c.ents...), two))
		if v := res.Covering("two"); v == nil || v.JWT != c.want {
			t.Errorf("%s: covering %+v", c.name, v)
		}
	}
}

// TestVerifyPresentation_onlyEntitlementsGrant: a term with no scopes is visible
// with no delegation, a scoped term never is, and an entitlement scope that no
// term uses covers nothing and is no error. The verifier takes no Requester, so
// Requester.scopes cannot count toward a term.
func TestVerifyPresentation_onlyEntitlementsGrant(t *testing.T) {
	w := newWorld(t)
	free, region := w.term("free", hostNews), w.term("region", hostNews, "dist:US")
	res := w.verify(w.direct(nil, free, region))
	if !res.Visible("free") || res.Visible("region") {
		t.Errorf("no delegation: free %v, region %v", res.Visible("free"), res.Visible("region"))
	}
	granted := w.verify(w.direct(w.pack(vectorio.ExchangeHost,
		w.mint(w.paywall, w.ent(hostPaywall, "unused:scope")),
		w.mint(w.paywall, w.ent(hostPaywall, "dist:US"))), free, region))
	if !granted.Visible("region") || granted.Entitlements[0].Reason != "" {
		t.Errorf("an authorized dist:US grant beside an unused scope: %v, visible %v", outcomes(granted),
			granted.Visible("region"))
	}
}

// TestVerifyPresentation_offerTerm: at execution the Exchange passes the term
// the signed offer carries, and the verifier matches that term's scopes, not
// the catalog's current ones.
func TestVerifyPresentation_offerTerm(t *testing.T) {
	w := newWorld(t)
	d := w.pack(vectorio.ExchangeHost, w.mint(w.paywall, w.ent(hostPaywall, "news:basic")))
	if w.verify(w.direct(d, w.term("t1", hostNews, "news:premium"))).Visible("t1") {
		t.Error("the catalog's current scopes are not covered, and must hide the term")
	}
	if !w.verify(w.direct(d, w.term("t1", hostNews, "news:basic", "news:premium"))).Visible("t1") {
		t.Error("the signed offer's term lists news:basic, which the entitlement covers")
	}
}

// TestVerifyPresentation_issuerSpelling: an iss in capitals or with :443 is
// the same issuer under the one host rule. It is authorized as the publisher
// or a listed contributor, its key is found in the directory of the host's
// normal form, and the result names it in that form.
func TestVerifyPresentation_issuerSpelling(t *testing.T) {
	w := newWorld(t)
	for _, c := range []struct {
		signer harness.KeyPair
		iss    string
		want   string
	}{
		{w.paywall, "PayWall.Example", hostPaywall},
		{w.paywall, "paywall.example:443", hostPaywall},
		{w.news, "News.Example", hostNews},
	} {
		raw := w.craftEntBy(c.signer, "", with(w.entClaims("news:premium"), "iss", c.iss), "")
		v := w.verify(w.direct(w.pack(vectorio.ExchangeHost, raw), premium(w))).Covering("premium")
		if v == nil || v.Issuer != stack.Host(t, c.want) {
			t.Errorf("iss %q: covering %+v, want issuer %q", c.iss, v, c.want)
		}
	}
}

// TestMayIssueFor pins the issuer rule on one manifest: the publisher itself or
// a listed contributor, compared under the one host rule, and nothing else; the
// entitlement endpoint's host gains no right to issue.
func TestMayIssueFor(t *testing.T) {
	m := listing("PayWall.Example", "cms.example:8443", "not a host")
	m.EntitlementEndpoint = proto.String("https://endpoint.example/fora")
	for _, c := range []struct {
		iss, publisher string
		want           bool
	}{
		{"news.example", "News.Example:443", true},
		{"paywall.example", "news.example", true},
		{"cms.example:8443", "news.example", true},
		{"cms.example", "news.example", false},
		{"endpoint.example", "news.example", false},
		{"sub.news.example", "news.example", false},
		{"", "news.example", false},
		{"", "", false},
	} {
		// An empty case is the zero Host, which names no party.
		iss, publisher := helpers.Host{}, helpers.Host{}
		if c.iss != "" {
			iss = stack.Host(t, c.iss)
		}
		if c.publisher != "" {
			publisher = stack.Host(t, c.publisher)
		}
		if got := helpers.MayIssueFor(iss, publisher, m); got != c.want {
			t.Errorf("MayIssueFor(%q, %q) = %v, want %v", c.iss, c.publisher, got, c.want)
		}
	}
}
