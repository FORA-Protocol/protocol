package helpers

import (
	"crypto/ed25519"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// trustCases are the configured issuer keys and the signatures.
func (f chainFixture) trustCases() []chainCase {
	f.t.Helper()
	t := f.t
	other := f.other
	issuer2 := f.issuer2
	mint := f.mint
	fail := chainFail
	c := f.c
	ok := f.ok
	return []chainCase{
		c(
			"untrusted_root",
			"the root is signed by a key that is not configured",
			f.chain("quote:*", other).mint(f.t),
			fail(DelegationBadSignature, 1),
		),
		trustedBy(
			c(
				"issuer_two_keys_old_signed",
				"two keys listed under one identity while a key is being replaced; the root signed with the old key verifies",
				mint(1, "quote:*"),
				ok([]string{"quote:*"}, 1),
			),
			f.trustedBoth,
		),
		trustedBy(
			c(
				"issuer_two_keys_new_signed",
				"two keys listed under one identity; the root signed with the new key verifies",
				f.chain("quote:*", issuer2).mint(f.t),
				ok([]string{"quote:*"}, 1),
			),
			f.trustedBoth,
		),
		trustedBy(
			c(
				"issuer_key_withdrawn",
				"only the new key is listed; a root signed with the withdrawn key is refused",
				mint(1, "quote:*"),
				fail(DelegationBadSignature, 1),
			),
			f.trustedNew,
		),
		c(
			"root_iss_not_configured",
			"root iss names an identity with no configured key",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"iss": "other.example"}}),
			fail(DelegationUntrustedIssuer, 1),
		),
		c(
			"root_signature_tampered",
			"the root payload was changed after signing",
			tamperPayload(t, mint(1, "quote:*")),
			fail(DelegationBadSignature, 1),
		),
		c(
			"child_signature_tampered",
			"the child payload was changed after signing",
			tamperPayload(t, mint(2, "quote:*")),
			fail(DelegationBadSignature, 2),
		),
	}
}

// linkageCases are the links from one token to the next.
func (f chainFixture) linkageCases() []chainCase {
	f.t.Helper()
	t := f.t
	other := f.other
	principalPub := f.principalPub
	otherPub := f.otherPub
	exp := chainExp
	aud := []string{vectorio.ExchangeHost}
	keys := []ed25519.PrivateKey{f.issuer, f.principal, f.agent, f.sub}
	holder := f.holder
	thumb := f.thumb
	mint := f.mint
	fail := chainFail
	c := f.c
	ok := f.ok
	// Parent substitution: a child minted under a root that names the principal,
	// re-attached to a root that names another key.
	otherRoot := f.chain("quote:*", keys[:1]...).heldBy(otherPub).mint(f.t)
	// A child whose linkage is right but whose signature was made with another key.
	rootForPrincipal := f.chain("quote:*", keys[:1]...).heldBy(principalPub).mint(f.t)
	forged := signCompact(
		t,
		other,
		map[string]any{"alg": "EdDSA", "typ": DelegationTokenType, "jwk": publicJWK(principalPub)},
		map[string]any{
			"iss":         thumb(principalPub),
			"aud":         aud,
			"exp":         exp,
			"cnf":         map[string]any{"jkt": holder},
			"scope":       "quote:*",
			"fora_parent": rootForPrincipal,
		},
	)
	ecJWK := map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
		"y":   "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
	}
	return []chainCase{
		c(
			"child_iss_wrong",
			"signature and jwk linkage are valid but iss is not the signing key's thumbprint",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"iss": "thistlecomb"}}),
			fail(DelegationChildIssuerMismatch, 2),
		),
		c(
			"child_signed_by_other_key",
			"jwk and iss name the principal, the signature was made with another key",
			forged,
			fail(DelegationBadSignature, 2),
		),
		c(
			"parent_substituted",
			"a child re-attached to a different valid root",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"fora_parent": otherRoot}}),
			fail(DelegationJWKMismatch, 2),
		),
		c(
			"child_jwk_not_parents_cnf",
			"the child's jwk is not the key the parent's cnf.jkt names",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{header: map[string]any{"jwk": publicJWK(otherPub)}}),
			fail(DelegationJWKMismatch, 2),
		),
		c(
			"child_jwk_missing",
			"",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{header: map[string]any{"jwk": nil}}),
			fail(DelegationBadJWK, 2),
		),
		c(
			"child_jwk_not_ed25519",
			"an EC P-256 jwk",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{header: map[string]any{"jwk": ecJWK}}),
			fail(DelegationBadJWK, 2),
		),
		c(
			"root_jwk_ignored",
			"a jwk on the root is not read; the configured key verifies it",
			mint(1, "quote:*", tokenSpec{header: map[string]any{"jwk": publicJWK(otherPub)}}),
			ok([]string{"quote:*"}, 1),
		),
	}
}
