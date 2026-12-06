package helpers

// The delegation chains the documentation spells out.

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// subAgentNote is the note of the Delegated Sub-Agent case.
const subAgentNote = "authentication page, Delegated Sub-Agent example: the legal agent narrows the IAM grant to " +
	"credit:read for a sub-agent, one hour shorter"

// documentedChain is one documented chain: what it is minted from, and the scopes,
// expiry and holder its verification returns.
type documentedChain struct {
	name, note string
	keys       []ed25519.PrivateKey // root first; keys[0] is the trusted issuer key
	holder     ed25519.PublicKey
	issuer     string
	audience   string
	scope      string
	exp        time.Time // the root's exp
	specs      []tokenSpec
	scopes     []string
	expiresAt  time.Time // the effective expiry
}

// row mints the chain and declares its expected outcome.
func (d documentedChain) row(t *testing.T) chainCase {
	t.Helper()
	token := testChain{
		keys: d.keys, holder: d.holder, issuer: d.issuer, audience: []string{d.audience},
		scope: d.scope, exp: float64(d.exp.Unix()),
	}.mint(t, d.specs...)
	root := d.keys[0].Public().(ed25519.PublicKey)
	holder := mustThumbprint(t, d.holder)
	return chainCase{
		Name:     d.name,
		Note:     d.note,
		Token:    token,
		Trusted:  []chainTrust{{Identity: d.issuer, KeyX: base64.RawURLEncoding.EncodeToString(root)}},
		Audience: d.audience,
		Holder:   holder,
		Now:      chainNow.Format(time.RFC3339),
		Expect: chainExpect{
			Valid:      true,
			RootIssuer: d.issuer,
			Holder:     holder,
			Scopes:     d.scopes,
			ExpiresAt:  d.expiresAt.UTC().Format(time.RFC3339),
			Depth:      len(d.keys),
		},
	}
}

// documentedChains are the chains the documentation embeds as real tokens, with
// the identities, audiences and scopes the pages' stories use. The conformance
// test in conformance/docdelegation_test.go finds every documented token, looks
// its case up here by name, and verifies it with VerifyDelegation under the
// case's inputs, so a page can never show a token that does not verify.
func documentedChains(t *testing.T) []chainCase {
	t.Helper()
	docs := append(authenticationPageChains(), walkthroughChains()...)
	out := make([]chainCase, 0, len(docs))
	for _, d := range docs {
		out = append(out, d.row(t))
	}
	return out
}

// authenticationPageChains are the authentication page's examples.
func authenticationPageChains() []documentedChain {
	market, _ := harness.KeyFromSeedBytes(fixedSeed(0xB0)).Pair()
	_, finbotPub := harness.KeyFromSeedBytes(fixedSeed(0xB1)).Pair()
	iam, _ := harness.KeyFromSeedBytes(fixedSeed(0xB2)).Pair()
	legal, legalPub := harness.KeyFromSeedBytes(fixedSeed(0xB3)).Pair()
	_, subAgentPub := harness.KeyFromSeedBytes(fixedSeed(0xB4)).Pair()
	hour := chainNow.Add(time.Hour)
	halfHour := chainNow.Add(30 * time.Minute)
	iamRoot := tokenSpec{claims: map[string]any{"jti": "iam-7c1e", "sub": "user@lawfirm.example"}}
	return []documentedChain{
		{
			name:   "docs_subscription_agent",
			note:   "authentication page, Subscription Agent example: a MarketData root token bound to FinBot's request key",
			keys:   []ed25519.PrivateKey{market},
			holder: finbotPub, issuer: "marketdata.example.com", audience: vectorio.ExchangeHost,
			scope: "subscription:marketdata-2026 quote:* earnings:*", exp: hour,
			specs:  []tokenSpec{{claims: map[string]any{"jti": "md-sub-2026-0481"}}},
			scopes: []string{"earnings:*", "quote:*", "subscription:marketdata-2026"}, expiresAt: hour,
		},
		{
			name:   "docs_enterprise_agent",
			note:   "authentication page, Enterprise Agent example: an IAM root token bound to the legal research agent's key",
			keys:   []ed25519.PrivateKey{iam},
			holder: legalPub, issuer: "iam.lawfirm.example", audience: vectorio.ExchangeHost,
			scope: "legal:case-law legal:statutes credit:read", exp: hour,
			specs:  []tokenSpec{iamRoot},
			scopes: []string{"credit:read", "legal:case-law", "legal:statutes"}, expiresAt: hour,
		},
		{
			name:   "docs_delegated_sub_agent",
			note:   subAgentNote,
			keys:   []ed25519.PrivateKey{iam, legal},
			holder: subAgentPub, issuer: "iam.lawfirm.example", audience: vectorio.ExchangeHost,
			scope: "legal:case-law legal:statutes credit:read", exp: hour,
			specs: []tokenSpec{iamRoot, {
				alg: "Ed25519",
				claims: map[string]any{
					"jti":   "legal-sub-0007",
					"scope": "credit:read",
					"exp":   float64(halfHour.Unix()),
				},
			}},
			scopes: []string{"credit:read"}, expiresAt: halfHour,
		},
	}
}

// walkthroughChains are the root tokens of the walkthroughs.
func walkthroughChains() []documentedChain {
	market, _ := harness.KeyFromSeedBytes(fixedSeed(0xB0)).Pair()
	_, hedgePub := harness.KeyFromSeedBytes(fixedSeed(0xB5)).Pair()
	calderHill, _ := harness.KeyFromSeedBytes(fixedSeed(0xB6)).Pair()
	_, litrevPub := harness.KeyFromSeedBytes(fixedSeed(0xB7)).Pair()
	yearEnd := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	return []documentedChain{
		{
			name:   "docs_walkthrough_v1",
			note:   "walkthrough v1 scenario B: the MarketData root token for the hedge fund's agent",
			keys:   []ed25519.PrivateKey{market},
			holder: hedgePub, issuer: "marketdata.example.com", audience: "exchange.marketdata.example.com",
			scope: "quote:* earnings:* news:read subscription:enterprise-sub-HF-001", exp: yearEnd,
			specs:     []tokenSpec{{claims: map[string]any{"jti": "md-hf-001-2026", "sub": "enterprise-sub-HF-001"}}},
			scopes:    []string{"earnings:*", "news:read", "quote:*", "subscription:enterprise-sub-HF-001"},
			expiresAt: yearEnd,
		},
		{
			name:   "docs_walkthrough_academic",
			note:   "academic walkthrough: Calder Hill's root token for the literature review agent",
			keys:   []ed25519.PrivateKey{calderHill},
			holder: litrevPub, issuer: "calderhill.example", audience: "exchange.scholarsgate.example",
			scope: "academic:* subscription:inst-sub-calderhill-2026", exp: yearEnd,
			specs: []tokenSpec{
				{claims: map[string]any{"jti": "inst-sub-calderhill-2026-0193", "sub": "inst-sub-calderhill-2026"}},
			},
			scopes: []string{"academic:*", "subscription:inst-sub-calderhill-2026"}, expiresAt: yearEnd,
		},
	}
}
