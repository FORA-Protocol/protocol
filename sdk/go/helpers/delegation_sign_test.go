package helpers

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// Test-only minting of profile tokens. The verifier never signs, so the signer
// lives beside the tests: the chain tests and the chain-case generator both
// mint with it from fixed seeds, and nothing here rewrites what it signs.

// Fixed scenario shared by the chain tests: an issuer, a principal, an agent, a
// sub-agent and the agent's holder key, all from fixed seeds, verified at a
// fixed clock. exp is one hour after that clock.
var (
	dIssuerPriv, dIssuerPub   = harness.KeyFromSeedBytes(fixedSeed(0xD1)).Pair()
	dPrincipal, dPrincipalPub = harness.KeyFromSeedBytes(fixedSeed(0xD2)).Pair()
	dAgent, _                 = harness.KeyFromSeedBytes(fixedSeed(0xD3)).Pair()
	dSub, _                   = harness.KeyFromSeedBytes(fixedSeed(0xD4)).Pair()
	_, dHolderPub             = harness.KeyFromSeedBytes(fixedSeed(0xD5)).Pair()
	dOther, dOtherPub         = harness.KeyFromSeedBytes(fixedSeed(0xD6)).Pair()
	dNow                      = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	dExp                      = float64(dNow.Add(time.Hour).Unix())
	dAud                      = []string{vectorio.ExchangeHost}
)

// publicJWK renders pub as the OKP JWK the protected jwk header carries.
func publicJWK(pub ed25519.PublicKey) map[string]any {
	return map[string]any{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub)}
}

func mustThumbprint(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	thumb, err := Thumbprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	return thumb
}

// signCompact signs header and claims with priv as a compact JWS: the exact
// bytes the verifier checks, with no re-serialization in between.
func signCompact(t *testing.T, priv ed25519.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	p, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sig := ed25519.Sign(priv, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// signCompactRaw signs header and payload exactly as given, bytes the JSON
// marshaller would never produce: trailing text after the object, a b64
// parameter, a non-object payload. The signature is valid over those bytes, so
// only the syntax checks can refuse the token.
func signCompactRaw(priv ed25519.PrivateKey, header, payload string) string {
	input := base64.RawURLEncoding.EncodeToString(
		[]byte(header),
	) + "." + base64.RawURLEncoding.EncodeToString(
		[]byte(payload),
	)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(input)))
}

// tokenSpec describes one token of a test chain. Zero values take the profile's
// happy-path defaults so a test names only what it changes.
type tokenSpec struct {
	alg    string         // "" → EdDSA
	header map[string]any // extra or overriding protected header members; a nil value deletes
	claims map[string]any // extra or overriding claims; a nil value deletes
}

// testChain is a chain to mint, root-first. keys[i] signs token i; the key token
// i's cnf.jkt names is keys[i+1] for every token but the last, where it is holder.
type testChain struct {
	keys     []ed25519.PrivateKey
	holder   ed25519.PublicKey
	issuer   string // the root's iss
	audience []string
	scope    string // "" sends no scope claim
	exp      float64
}

// heldBy is the chain with another holder key.
func (c testChain) heldBy(holder ed25519.PublicKey) testChain {
	c.holder = holder
	return c
}

// scoped is the chain with another root scope.
func (c testChain) scoped(scope string) testChain {
	c.scope = scope
	return c
}

// expiring is the chain with another exp.
func (c testChain) expiring(exp float64) testChain {
	c.exp = exp
	return c
}

// mint mints the chain; specs[i] changes token i, and a token past them takes the
// defaults. It returns the terminal token, the one Delegation.token carries.
func (c testChain) mint(t *testing.T, specs ...tokenSpec) string {
	t.Helper()
	if len(specs) > len(c.keys) {
		t.Fatalf("testChain: %d keys, %d specs", len(c.keys), len(specs))
	}
	specs = append(specs, make([]tokenSpec, len(c.keys)-len(specs))...)
	var parent string
	for i, priv := range c.keys {
		parent = signCompact(t, priv, c.header(i, specs[i]), c.claims(t, i, parent, specs[i]))
	}
	return parent
}

// header is the protected header of token i.
func (c testChain) header(i int, spec tokenSpec) map[string]any {
	alg := spec.alg
	if alg == "" {
		alg = "EdDSA"
	}
	header := map[string]any{"alg": alg, "typ": DelegationTokenType}
	if i > 0 {
		header["jwk"] = publicJWK(c.keys[i].Public().(ed25519.PublicKey))
	}
	override(header, spec.header)
	return header
}

// claims are the claims of token i, whose parent token is parent.
func (c testChain) claims(t *testing.T, i int, parent string, spec tokenSpec) map[string]any {
	t.Helper()
	iss := c.issuer
	if i > 0 {
		iss = mustThumbprint(t, c.keys[i].Public().(ed25519.PublicKey))
	}
	holder := c.holder
	if i+1 < len(c.keys) {
		holder = c.keys[i+1].Public().(ed25519.PublicKey)
	}
	claims := map[string]any{
		"iss": iss,
		"aud": c.audience,
		"exp": c.exp,
		"cnf": map[string]any{"jkt": mustThumbprint(t, holder)},
	}
	if c.scope != "" {
		claims["scope"] = c.scope
	}
	if parent != "" {
		claims["fora_parent"] = parent
	}
	override(claims, spec.claims)
	return claims
}

// override writes changes onto members; a nil value deletes the member.
func override(members, changes map[string]any) {
	for k, v := range changes {
		if v == nil {
			delete(members, k)
		} else {
			members[k] = v
		}
	}
}

// dChain is the scenario's chain over the given signing keys, root first.
func dChain(keys ...ed25519.PrivateKey) testChain {
	return testChain{
		keys: keys, holder: dHolderPub, issuer: "marketdata.example",
		audience: dAud, scope: "quote:*", exp: dExp,
	}
}
