package helpers

// The delegation chains the documentation spells out, the tamper helper they use and the
// replay of the committed chains, in a file of their own so that
// gen_delegation_chains_test.go stays under its length entry.

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// subAgentNote is the note of the Delegated Sub-Agent case.
const subAgentNote = "authentication page, Delegated Sub-Agent example: the legal agent narrows the IAM grant to " +
	"credit:read for a sub-agent, one hour shorter"

// documentedChains are the chains the documentation embeds as real tokens, with
// the identities, audiences and scopes the pages' stories use. The conformance
// test in conformance/docdelegation_test.go finds every documented token, looks
// its case up here by name, and verifies it with VerifyDelegation under the
// case's inputs, so a page can never show a token that does not verify.
func documentedChains(t *testing.T) []chainCase {
	t.Helper()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nowStr := now.Format(time.RFC3339)
	trust := func(identity string, pub ed25519.PublicKey) []chainTrust {
		return []chainTrust{{Identity: identity, KeyX: base64.RawURLEncoding.EncodeToString(pub)}}
	}
	expect := func(iss, holder string, scopes []string, exp time.Time, depth int) chainExpect {
		return chainExpect{
			Valid:      true,
			RootIssuer: iss,
			Holder:     holder,
			Scopes:     scopes,
			ExpiresAt:  exp.UTC().Format(time.RFC3339),
			Depth:      depth,
		}
	}
	market, marketPub := harness.KeyFromSeedBytes(fixedSeed(0xB0)).Pair()
	_, finbotPub := harness.KeyFromSeedBytes(fixedSeed(0xB1)).Pair()
	iam, iamPub := harness.KeyFromSeedBytes(fixedSeed(0xB2)).Pair()
	legal, legalPub := harness.KeyFromSeedBytes(fixedSeed(0xB3)).Pair()
	_, subAgentPub := harness.KeyFromSeedBytes(fixedSeed(0xB4)).Pair()
	_, hedgePub := harness.KeyFromSeedBytes(fixedSeed(0xB5)).Pair()
	calderHill, calderHillPub := harness.KeyFromSeedBytes(fixedSeed(0xB6)).Pair()
	_, litrevPub := harness.KeyFromSeedBytes(fixedSeed(0xB7)).Pair()

	hour := now.Add(time.Hour)
	yearEnd := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	return []chainCase{
		{
			Name: "docs_subscription_agent",
			Note: "authentication page, Subscription Agent example: a MarketData root token bound to FinBot's request key",
			Token: mintChain(
				t,
				[]ed25519.PrivateKey{market},
				finbotPub,
				"marketdata.example.com",
				[]string{vectorio.ExchangeHost},
				"subscription:marketdata-2026 quote:* earnings:*",
				float64(hour.Unix()),
				[]tokenSpec{{claims: map[string]any{"jti": "md-sub-2026-0481"}}},
			),
			Trusted: trust(
				"marketdata.example.com",
				marketPub,
			),
			Audience: vectorio.ExchangeHost,
			Holder:   mustThumbprint(t, finbotPub),
			Now:      nowStr,
			Expect: expect(
				"marketdata.example.com",
				mustThumbprint(t, finbotPub),
				[]string{"earnings:*", "quote:*", "subscription:marketdata-2026"},
				hour,
				1,
			),
		},
		{
			Name: "docs_enterprise_agent",
			Note: "authentication page, Enterprise Agent example: an IAM root token bound to the legal research agent's key",
			Token: mintChain(
				t,
				[]ed25519.PrivateKey{iam},
				legalPub,
				"iam.lawfirm.example",
				[]string{vectorio.ExchangeHost},
				"legal:case-law legal:statutes credit:read",
				float64(hour.Unix()),
				[]tokenSpec{{claims: map[string]any{"jti": "iam-7c1e", "sub": "user@lawfirm.example"}}},
			),
			Trusted: trust(
				"iam.lawfirm.example",
				iamPub,
			),
			Audience: vectorio.ExchangeHost,
			Holder:   mustThumbprint(t, legalPub),
			Now:      nowStr,
			Expect: expect(
				"iam.lawfirm.example",
				mustThumbprint(t, legalPub),
				[]string{"credit:read", "legal:case-law", "legal:statutes"},
				hour,
				1,
			),
		},
		{
			Name: "docs_delegated_sub_agent",
			Note: subAgentNote,
			Token: mintChain(
				t,
				[]ed25519.PrivateKey{iam, legal},
				subAgentPub,
				"iam.lawfirm.example",
				[]string{vectorio.ExchangeHost},
				"legal:case-law legal:statutes credit:read",
				float64(hour.Unix()),
				[]tokenSpec{
					{claims: map[string]any{"jti": "iam-7c1e", "sub": "user@lawfirm.example"}},
					{
						alg: "Ed25519",
						claims: map[string]any{
							"jti":   "legal-sub-0007",
							"scope": "credit:read",
							"exp":   float64(now.Add(30 * time.Minute).Unix()),
						},
					},
				},
			),
			Trusted: trust(
				"iam.lawfirm.example",
				iamPub,
			),
			Audience: vectorio.ExchangeHost,
			Holder:   mustThumbprint(t, subAgentPub),
			Now:      nowStr,
			Expect: expect(
				"iam.lawfirm.example",
				mustThumbprint(t, subAgentPub),
				[]string{"credit:read"},
				now.Add(30*time.Minute),
				2,
			),
		},
		{
			Name: "docs_walkthrough_v1",
			Note: "walkthrough v1 scenario B: the MarketData root token for the hedge fund's agent",
			Token: mintChain(
				t,
				[]ed25519.PrivateKey{market},
				hedgePub,
				"marketdata.example.com",
				[]string{"exchange.marketdata.example.com"},
				"quote:* earnings:* news:read subscription:enterprise-sub-HF-001",
				float64(yearEnd.Unix()),
				[]tokenSpec{{claims: map[string]any{"jti": "md-hf-001-2026", "sub": "enterprise-sub-HF-001"}}},
			),
			Trusted: trust(
				"marketdata.example.com",
				marketPub,
			),
			Audience: "exchange.marketdata.example.com",
			Holder:   mustThumbprint(t, hedgePub),
			Now:      nowStr,
			Expect: expect(
				"marketdata.example.com",
				mustThumbprint(t, hedgePub),
				[]string{"earnings:*", "news:read", "quote:*", "subscription:enterprise-sub-HF-001"},
				yearEnd,
				1,
			),
		},
		{
			Name: "docs_walkthrough_academic",
			Note: "academic walkthrough: Calder Hill's root token for the literature review agent",
			Token: mintChain(
				t,
				[]ed25519.PrivateKey{calderHill},
				litrevPub,
				"calderhill.example",
				[]string{"exchange.scholarsgate.example"},
				"academic:* subscription:inst-sub-calderhill-2026",
				float64(yearEnd.Unix()),
				[]tokenSpec{
					{claims: map[string]any{"jti": "inst-sub-calderhill-2026-0193", "sub": "inst-sub-calderhill-2026"}},
				},
			),
			Trusted: trust(
				"calderhill.example",
				calderHillPub,
			),
			Audience: "exchange.scholarsgate.example",
			Holder:   mustThumbprint(t, litrevPub),
			Now:      nowStr,
			Expect: expect(
				"calderhill.example",
				mustThumbprint(t, litrevPub),
				[]string{"academic:*", "subscription:inst-sub-calderhill-2026"},
				yearEnd,
				1,
			),
		},
	}
}

// tamperPayload flips one character of the outer token's payload so the
// signature no longer covers what is read.
func tamperPayload(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("not a compact JWS")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	// "quote" → "quotf": still valid JSON and a valid scope, only the bytes differ.
	changed := strings.Replace(string(payload), "quote", "quotf", 1)
	if changed == string(payload) {
		t.Fatal("payload had nothing to tamper")
	}
	return parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(changed)) + "." + parts[2]
}

// input is the VerifyDelegation input the case declares: its token, audience, holder,
// clock and trusted issuers.
func (c chainCase) input(t *testing.T) DelegationInput {
	t.Helper()
	in := DelegationInput{Token: []byte(c.Token), Audience: c.Audience, Holder: c.Holder}
	in.Now = c.now(t)
	for _, tr := range c.Trusted {
		in.TrustedIssuers = append(in.TrustedIssuers, tr.issuer(t))
	}
	return in
}

// now is the instant the case verifies at.
func (c chainCase) now(t *testing.T) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, c.Now)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// issuer is the trusted issuer the case row declares.
func (tr chainTrust) issuer(t *testing.T) TrustedIssuer {
	t.Helper()
	x, err := base64.RawURLEncoding.DecodeString(tr.KeyX)
	if err != nil {
		t.Fatal(err)
	}
	return TrustedIssuer{Identity: tr.Identity, Key: ed25519.PublicKey(x)}
}

// TestDelegationChainsReplay drives the committed file through VerifyDelegation
// and compares with the declared outcome of every case.
func TestDelegationChainsReplay(t *testing.T) {
	var doc chainFile
	err := vectorio.Load(delegationChainsPath, &doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("no cases")
	}
	var passed, refused int
	for _, c := range doc.Cases {
		t.Run(c.Name, func(t *testing.T) {
			in := c.input(t)
			got, err := VerifyDelegation(in)
			if !c.Expect.Valid {
				refused++
				var de *DelegationError
				if !errors.As(err, &de) {
					t.Fatalf("expected refusal %s, got %v (%+v)", c.Expect.Failure, err, got)
				}
				if string(de.Failure) != c.Expect.Failure {
					t.Fatalf("expected failure %s, got %s: %v", c.Expect.Failure, de.Failure, err)
				}
				if de.Token != c.Expect.Token {
					t.Fatalf("expected the refusal on token %d, got token %d: %v", c.Expect.Token, de.Token, err)
				}
				return
			}
			passed++
			if err != nil {
				t.Fatalf("expected success, got %v", err)
			}
			if got.RootIssuer != c.Expect.RootIssuer || got.Holder != c.Expect.Holder || got.Depth != c.Expect.Depth ||
				strings.Join(got.Scopes, " ") != strings.Join(c.Expect.Scopes, " ") ||
				got.ExpiresAt.UTC().Format(time.RFC3339) != c.Expect.ExpiresAt {
				t.Fatalf("result %+v does not match the declared outcome %+v", got, c.Expect)
			}
		})
	}
	if passed == 0 || refused == 0 {
		t.Fatalf("cases must carry both outcomes; got %d/%d", passed, refused)
	}
}
