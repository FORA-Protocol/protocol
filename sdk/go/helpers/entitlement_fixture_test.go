package helpers_test

// The cast and the calls the profile 1.1 entitlement tests share. The agent is
// the harness's fixture agent (harness.TheAgent, at harness.AgentHost) and the
// Exchange the fixed one (vectorio.ExchangeHost). The rest of the cast is the
// profile's worked example: the sites news.example and music.example, their
// shared issuer paywall.example, and other.example, which no site lists. Keys
// come from the harness, and the two key books are stack.KeyBook sources the
// tests list them in.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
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

const (
	hostBroker  = "broker-one.example"
	hostNews    = "news.example"
	hostMusic   = "music.example"
	hostPaywall = "paywall.example"
	hostOther   = "other.example"
)

// year is how long before and after the clock a listed key is valid.
const year = 365 * 24 * time.Hour

// world is one Exchange's view of the cast at one instant: the keys, both key
// books with every party's key listed for a year around now, the sites' issuer
// rules and the operator's blocklist.
type world struct {
	t               *testing.T
	now             time.Time
	agent           harness.KeyPair
	paywall         harness.KeyPair
	news            harness.KeyPair
	other           harness.KeyPair
	agentKeys       *stack.KeyBook
	entitlementKeys *stack.KeyBook
	manifests       map[string]*forav1.WellKnownManifest
	blocked         map[helpers.Host]bool
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{
		t: t, now: harness.NewClock(t).Now(),
		agent: harness.TheAgent(t).Keys, paywall: harness.Key(t, hostPaywall),
		news: harness.Key(t, hostNews), other: harness.Key(t, hostOther),
		agentKeys: stack.NewKeyBook(t), entitlementKeys: stack.NewKeyBook(t),
		manifests: map[string]*forav1.WellKnownManifest{
			hostNews: listing(hostPaywall), hostMusic: listing(hostPaywall),
		},
		blocked: map[helpers.Host]bool{},
	}
	w.agentKeys.List(t, stack.Host(t, harness.AgentHost), w.agent, w.now.Add(-year), w.now.Add(year))
	for name, k := range map[string]harness.KeyPair{hostPaywall: w.paywall, hostNews: w.news, hostOther: w.other} {
		w.entitlementKeys.List(t, stack.Host(t, name), k, w.now.Add(-year), w.now.Add(year))
	}
	return w
}

// listing is a publisher's fora.json that lists contributors.
func listing(contributors ...string) *forav1.WellKnownManifest {
	m := &forav1.WellKnownManifest{}
	for _, c := range contributors {
		m.CatalogContributors = append(m.CatalogContributors, &forav1.CatalogContributor{Domain: c})
	}
	return m
}

// verdict is the Exchange's issuer authorization: the issuer rule on the term's
// site, then the operator's blocklist.
func (w *world) verdict(iss helpers.Host, t helpers.Term) helpers.IssuerVerdict {
	switch {
	case !helpers.MayIssueFor(iss, t.Publisher, w.manifests[t.Publisher.String()]):
		return helpers.IssuerNotListed
	case w.blocked[iss]:
		return helpers.IssuerBlocked
	default:
		return helpers.IssuerAuthorized
	}
}

// ent describes an entitlement issuer grants the agent, with the defaults the
// cases share: iat an hour before now and exp a day after.
func (w *world) ent(issuer string, scopes ...string) helpers.Entitlement {
	return helpers.Entitlement{
		Issuer: stack.Host(w.t, issuer), Subject: stack.Host(w.t, harness.AgentHost), Scopes: scopes,
		IssuedAt: w.now.Add(-time.Hour), ExpiresAt: w.now.Add(24 * time.Hour),
	}
}

// mint signs e with key, a key listed until a year from now.
func (w *world) mint(key harness.KeyPair, e helpers.Entitlement) string {
	w.t.Helper()
	jwt, err := helpers.MintEntitlement(helpers.EntitlementSigningKey{Signer: key.Private, NotAfter: w.now.Add(year)}, e)
	if err != nil {
		w.t.Fatalf("mint: %v", err)
	}
	return jwt
}

// pack packs ents into the agent's presentation to aud, signed now.
func (w *world) pack(aud string, ents ...string) *forav1.Delegation {
	w.t.Helper()
	p := presentation(w, ents...)
	p.Audience = stack.Host(w.t, aud)
	d, err := helpers.PackPresentation(p)
	if err != nil {
		w.t.Fatalf("pack: %v", err)
	}
	return d
}

// premium is the gated term most cases check against.
func premium(w *world) helpers.Term { return w.term("premium", hostNews, "news:premium") }

// presentation is the agent's presentation of ents to the Exchange, signed now.
func presentation(w *world, ents ...string) helpers.Presentation {
	return helpers.Presentation{
		Key: w.agent.Private, Agent: stack.Host(w.t, harness.AgentHost), Audience: stack.Host(w.t, vectorio.ExchangeHost),
		Entitlements: ents, Now: w.now,
	}
}

// direct is a check of d on the agent's own call to the Exchange, against terms.
func (w *world) direct(d *forav1.Delegation, terms ...helpers.Term) helpers.DelegationCheck {
	return helpers.DelegationCheck{
		Delegation: d, RequesterDomain: stack.Host(w.t, harness.AgentHost), Caller: stack.Host(w.t, harness.AgentHost),
		Self: stack.Host(w.t, vectorio.ExchangeHost), Terms: terms, AuthorizeIssuer: w.verdict,
		AgentKeys: w.agentKeys, EntitlementKeys: w.entitlementKeys, Now: w.now,
	}
}

// verify runs VerifyPresentation, which refuses only an oversized delegation.
func (w *world) verify(c helpers.DelegationCheck) *helpers.DelegationResult {
	w.t.Helper()
	res, err := helpers.VerifyPresentation(w.t.Context(), c)
	if err != nil {
		w.t.Fatalf("VerifyPresentation: %v", err)
	}
	return res
}

// term is a candidate term of publisher with scopes.
func (w *world) term(id, publisher string, scopes ...string) helpers.Term {
	return helpers.Term{ID: id, Publisher: stack.Host(w.t, publisher), Scopes: scopes}
}

// outcomes renders each entitlement's outcome: its reason, or "ok" when it
// verified.
func outcomes(res *helpers.DelegationResult) []helpers.CheckReason {
	out := make([]helpers.CheckReason, len(res.Entitlements))
	for i, o := range res.Entitlements {
		out[i] = o.Reason
		if o.Verified != nil {
			out[i] = "ok"
		}
	}
	return out
}

// segments decodes a compact JWT's header and claims as the wire carries them,
// for the tests that check what a signer wrote.
func segments(t *testing.T, jwt string) (header, claims map[string]json.RawMessage) {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("%q is not a compact JWS", jwt)
	}
	for i, dst := range []*map[string]json.RawMessage{&header, &claims} {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, dst); err != nil {
			t.Fatal(err)
		}
	}
	return header, claims
}

// wantMembers checks that m has exactly the members want.
func wantMembers(t *testing.T, what string, m map[string]json.RawMessage, want ...string) {
	t.Helper()
	got := slices.Sorted(maps.Keys(m))
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s members = %v, want exactly %v", what, got, want)
	}
}

// wantHeader checks that a profile JWT's header is exactly alg EdDSA, typ and
// the signing key's thumbprint as kid.
func wantHeader(t *testing.T, jwt, typ string, key harness.KeyPair) {
	t.Helper()
	hdr, _ := segments(t, jwt)
	wantMembers(t, "header", hdr, "alg", "typ", "kid")
	kid := stack.Thumbprint(t, key)
	if string(hdr["alg"]) != `"EdDSA"` || string(hdr["typ"]) != `"`+typ+`"` || string(hdr["kid"]) != `"`+kid+`"` {
		t.Errorf("header = %s %s %s, want EdDSA, %s, %s", hdr["alg"], hdr["typ"], hdr["kid"], typ, kid)
	}
}

// claimsJSON renders claims, then appends extra raw members, which is how a
// duplicate member is written.
func claimsJSON(t *testing.T, claims map[string]any, extra string) string {
	t.Helper()
	b, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	if extra == "" {
		return string(b)
	}
	return string(b[:len(b)-1]) + "," + extra + "}"
}

// header is a profile header with typ and kid, and extra raw members.
func header(typ, kid, extra string) string {
	h := fmt.Sprintf(`{"alg":"EdDSA","typ":%q,"kid":%q`, typ, kid)
	if extra != "" {
		h += "," + extra
	}
	return h + "}"
}

// p256Signer is a crypto.Signer over a P-256 key, as a KMS or an HSM may hold one: a
// signer the profile's Ed25519 tokens refuse. Its scalar is the seed of the harness
// key "p256-signer".
func p256Signer(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), harness.Key(t, "p256-signer").Private.Seed())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// capitalized is host with the first letter of each label in upper case: the same
// host under the one host rule, spelled another way.
func capitalized(host string) string {
	labels := strings.Split(host, ".")
	for i, l := range labels {
		if l != "" {
			labels[i] = strings.ToUpper(l[:1]) + l[1:]
		}
	}
	return strings.Join(labels, ".")
}

// with is a copy of m with k set to v, or removed when v is nil.
func with(m map[string]any, k string, v any) map[string]any {
	out := maps.Clone(m)
	if v == nil {
		delete(out, k)
	} else {
		out[k] = v
	}
	return out
}

// presClaims are a valid presentation's claims from the agent to the Exchange,
// signed now.
func (w *world) presClaims(ents ...string) map[string]any {
	if ents == nil {
		ents = []string{}
	}
	return map[string]any{
		"iss": harness.AgentHost, "aud": vectorio.ExchangeHost, "iat": w.now.Unix(), "exp": w.now.Unix() + 300,
		"jti": "p1", "fora_ent": ents,
	}
}

// craft signs a presentation by hand with the agent's key: header members
// hdrExtra beside alg, typ and kid, the claims, and extra raw claim members.
func (w *world) craft(hdrExtra string, claims map[string]any, extra string) *forav1.Delegation {
	w.t.Helper()
	hdr := header(helpers.PresentationTokenType, stack.Thumbprint(w.t, w.agent), hdrExtra)
	return &forav1.Delegation{Presentation: harness.SignCompactRaw(w.agent.Private, hdr, claimsJSON(w.t, claims, extra))}
}

// scopeList is n distinct scopes, each size characters long.
func scopeList(n, size int) []string {
	scopes := make([]string, n)
	for i := range scopes {
		scopes[i] = fmt.Sprintf("s%0*d", size-1, i)
	}
	return scopes
}

// entClaims are a valid entitlement's claims from paywall.example for the
// agent, iat an hour before now and exp a day after.
func (w *world) entClaims(scope string) map[string]any {
	return map[string]any{
		"iss": hostPaywall, "sub": harness.AgentHost, "scope": scope, "iat": w.now.Unix() - 3600,
		"exp": w.now.Unix() + 86400, "jti": "e1",
	}
}

// craftEnt signs an entitlement by hand with paywall.example's key: hdr, or
// the profile header when hdr is empty, the claims and extra raw claim members.
func (w *world) craftEnt(hdr string, claims map[string]any, extra string) string {
	w.t.Helper()
	return w.craftEntBy(w.paywall, hdr, claims, extra)
}

// craftEntBy is craftEnt with key in place of paywall.example's.
func (w *world) craftEntBy(key harness.KeyPair, hdr string, claims map[string]any, extra string) string {
	w.t.Helper()
	if hdr == "" {
		hdr = header(helpers.EntitlementTokenType, stack.Thumbprint(w.t, key), "")
	}
	return harness.SignCompactRaw(key.Private, hdr, claimsJSON(w.t, claims, extra))
}

// verifyAt packs ents into a presentation signed at now and verifies it at now
// against the premium term.
func (w *world) verifyAt(now time.Time, ents ...string) *helpers.DelegationResult {
	w.t.Helper()
	p := presentation(w, ents...)
	p.Now = now
	d, err := helpers.PackPresentation(p)
	if err != nil {
		w.t.Fatalf("pack: %v", err)
	}
	check := w.direct(d, premium(w))
	check.Now = now
	return w.verify(check)
}
