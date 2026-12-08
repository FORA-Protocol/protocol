package helpers

import (
	"encoding/json"
)

// depthCases are the chain depths the profile allows and refuses.
func (f chainFixture) depthCases() []chainCase {
	f.t.Helper()
	issuer := f.issuer
	principal := f.principal
	agent := f.agent
	sub := f.sub
	other := f.other
	mint := f.mint
	fail := chainFail
	c := f.c
	ok := f.ok
	return []chainCase{
		c(
			"root_only_eddsa",
			"one token, alg EdDSA, holder bound to the request key",
			mint(1, "quote:* earnings:*"),
			ok([]string{"earnings:*", "quote:*"}, 1),
		),
		c(
			"root_only_ed25519",
			"one token, alg Ed25519 (RFC 9864)",
			mint(1, "quote:*", tokenSpec{alg: "Ed25519"}),
			ok([]string{"quote:*"}, 1),
		),
		c(
			"two_tokens",
			"root EdDSA, child Ed25519 narrowing scope",
			mint(
				2,
				"quote:* earnings:*",
				tokenSpec{},
				tokenSpec{alg: "Ed25519", claims: map[string]any{"scope": "earnings:*"}},
			),
			ok([]string{"earnings:*"}, 2),
		),
		c(
			"two_tokens_mixed_reverse",
			"root Ed25519, child EdDSA",
			mint(2, "quote:*", tokenSpec{alg: "Ed25519"}, tokenSpec{}),
			ok([]string{"quote:*"}, 2),
		),
		c(
			"three_tokens",
			"root, principal, agent",
			mint(3, "quote:*", tokenSpec{}, tokenSpec{}, tokenSpec{claims: map[string]any{"scope": "quote:AAPL"}}),
			ok([]string{"quote:AAPL"}, 3),
		),
		c(
			"four_tokens",
			"the deepest chain the profile allows",
			mint(
				4,
				"quote:*",
				tokenSpec{},
				tokenSpec{},
				tokenSpec{},
				tokenSpec{claims: map[string]any{"scope": "quote:AAPL"}},
			),
			ok([]string{"quote:AAPL"}, 4),
		),
		c(
			"five_tokens",
			"a fifth token is never decoded",
			f.chain("quote:*", issuer, principal, agent, sub, other).mint(f.t),
			fail(DelegationTooDeep, 0),
		),
		c(
			"five_tokens_fifth_malformed",
			"the fifth token is not a compact JWS; depth is counted before it would be decoded, so the outcome is too_deep, "+
				"not malformed",
			mint(4, "quote:*", tokenSpec{claims: map[string]any{"fora_parent": "not-a-compact-jws"}}),
			fail(DelegationTooDeep, 0),
		),
	}
}

// jtiCases are the jti claim.
func (f chainFixture) jtiCases() []chainCase {
	f.t.Helper()
	mint := f.mint
	ok := f.ok
	fail := chainFail
	c := f.c
	return []chainCase{
		c(
			"jti_present",
			"jti is recommended and checked for shape only",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"jti": "md-2026-000481"}}),
			ok([]string{"quote:*"}, 1),
		),
		c(
			"jti_empty",
			"an empty jti is a bad claim",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"jti": ""}}),
			fail(DelegationBadClaim, 0),
		),
	}
}

// headerCases are the protected header rules.
func (f chainFixture) headerCases() []chainCase {
	f.t.Helper()
	mint := f.mint
	fail := chainFail
	c := f.c
	return []chainCase{
		c(
			"typ_missing",
			"typ fora-delegation+jwt is required on every token",
			mint(1, "quote:*", tokenSpec{header: map[string]any{"typ": nil}}),
			fail(DelegationBadTyp, 0),
		),
		c(
			"typ_wrong_on_child",
			"typ JWT on a child",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{header: map[string]any{"typ": "JWT"}}),
			fail(DelegationBadTyp, 0),
		),
		c(
			"root_typ_wrong_under_child",
			"typ JWT on the root under a valid child: every token's header is checked",
			mint(2, "quote:*", tokenSpec{header: map[string]any{"typ": "JWT"}}, tokenSpec{}),
			fail(DelegationBadTyp, 0),
		),
		c(
			"middle_typ_wrong",
			"typ JWT on the middle token of three",
			mint(3, "quote:*", tokenSpec{}, tokenSpec{header: map[string]any{"typ": "JWT"}}, tokenSpec{}),
			fail(DelegationBadTyp, 0),
		),
		c(
			"alg_es256",
			"only EdDSA and Ed25519 are accepted",
			mint(1, "quote:*", tokenSpec{alg: "ES256"}),
			fail(DelegationBadAlg, 0),
		),
		c(
			"crit_present",
			"the profile defines no critical header parameters",
			mint(1, "quote:*", tokenSpec{header: map[string]any{"crit": []string{"b64"}, "b64": false}}),
			fail(DelegationCritPresent, 0),
		),
	}
}

// claimCases are required claims and their types.
func (f chainFixture) claimCases() []chainCase {
	f.t.Helper()
	mint := f.mint
	fail := chainFail
	c := f.c
	return []chainCase{
		c(
			"iss_missing",
			"",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"iss": nil}}),
			fail(DelegationMissingClaim, 0),
		),
		c(
			"aud_missing",
			"",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"aud": nil}}),
			fail(DelegationMissingClaim, 0),
		),
		c(
			"cnf_missing",
			"",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"cnf": nil}}),
			fail(DelegationMissingClaim, 0),
		),
		c(
			"exp_missing",
			"",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"exp": nil}}),
			fail(DelegationMissingClaim, 0),
		),
		c(
			"exp_not_a_number",
			"exp as a string",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"exp": "1781787345"}}),
			fail(DelegationBadClaim, 0),
		),
		c(
			"exp_out_of_range",
			"exp 1e400 is not a finite number",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"exp": json.Number("1e400")}}),
			fail(DelegationBadClaim, 0),
		),
	}
}
