package helpers

import (
	"crypto/ed25519"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// chainIssuer is the identity the chain cases' roots name.
const chainIssuer = "marketdata.example"

// chainNow is the instant the chain cases verify at, and chainExp, one hour later,
// the exp their tokens carry unless a case changes it.
var (
	chainNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	chainExp = float64(chainNow.Add(time.Hour).Unix())
)

// chainFixture holds the keys the chain cases are minted from, all from fixed seeds.
type chainFixture struct {
	t                                           *testing.T
	issuer, principal, agent, sub, other        ed25519.PrivateKey
	issuer2                                     ed25519.PrivateKey // the replacement key for chainIssuer
	principalPub, agentPub, holderPub, otherPub ed25519.PublicKey
	holder                                      string
	trusted, trustedBoth, trustedNew            []chainTrust
}

func newChainFixture(t *testing.T) chainFixture {
	t.Helper()
	f := chainFixture{t: t}
	var issuerPub, issuer2Pub ed25519.PublicKey
	f.issuer, issuerPub = harness.KeyFromSeedBytes(fixedSeed(0xA1)).Pair()
	f.principal, f.principalPub = harness.KeyFromSeedBytes(fixedSeed(0xA2)).Pair()
	f.agent, f.agentPub = harness.KeyFromSeedBytes(fixedSeed(0xA3)).Pair()
	f.sub, _ = harness.KeyFromSeedBytes(fixedSeed(0xA4)).Pair()
	_, f.holderPub = harness.KeyFromSeedBytes(fixedSeed(0xA5)).Pair()
	f.other, f.otherPub = harness.KeyFromSeedBytes(fixedSeed(0xA6)).Pair()
	f.issuer2, issuer2Pub = harness.KeyFromSeedBytes(fixedSeed(0xA7)).Pair()
	f.trusted = []chainTrust{{Identity: chainIssuer, KeyX: base64.RawURLEncoding.EncodeToString(issuerPub)}}
	f.trustedBoth = slices.Concat(
		f.trusted,
		[]chainTrust{{Identity: chainIssuer, KeyX: base64.RawURLEncoding.EncodeToString(issuer2Pub)}},
	)
	f.trustedNew = f.trustedBoth[1:]
	f.holder = mustThumbprint(t, f.holderPub)
	return f
}

func (f chainFixture) thumb(pub ed25519.PublicKey) string { return mustThumbprint(f.t, pub) }

// chain is a test chain of the given keys, bound to the holder key.
func (f chainFixture) chain(scope string, keys ...ed25519.PrivateKey) testChain {
	return testChain{
		keys: keys, holder: f.holderPub, issuer: chainIssuer,
		audience: []string{vectorio.ExchangeHost}, scope: scope, exp: chainExp,
	}
}

// mint mints a chain of depth tokens; a token past the specs given takes the defaults.
func (f chainFixture) mint(depth int, scope string, specs ...tokenSpec) string {
	f.t.Helper()
	keys := []ed25519.PrivateKey{f.issuer, f.principal, f.agent, f.sub}
	return f.chain(scope, keys[:depth]...).mint(f.t, specs...)
}

func (f chainFixture) ok(scopes []string, depth int) chainExpect {
	return chainExpect{
		Valid:      true,
		RootIssuer: chainIssuer,
		Holder:     f.holder,
		Scopes:     scopes,
		ExpiresAt:  chainNow.Add(time.Hour).UTC().Format(time.RFC3339),
		Depth:      depth,
	}
}

func (f chainFixture) okAt(scopes []string, depth int, expiresAt time.Time) chainExpect {
	e := f.ok(scopes, depth)
	e.ExpiresAt = expiresAt.UTC().Format(time.RFC3339)
	return e
}

func chainFail(failure DelegationFailure, token int) chainExpect {
	return chainExpect{Valid: false, Failure: string(failure), Token: token}
}

func (f chainFixture) c(name, note, token string, expect chainExpect) chainCase {
	return chainCase{
		Name:     name,
		Note:     note,
		Token:    token,
		Trusted:  f.trusted,
		Audience: vectorio.ExchangeHost,
		Holder:   f.holder,
		Now:      chainNow.Format(time.RFC3339),
		Expect:   expect,
	}
}

// trustedBy returns cc verified against the trusted issuers given.
func trustedBy(cc chainCase, trusted []chainTrust) chainCase {
	cc.Trusted = trusted
	return cc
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
