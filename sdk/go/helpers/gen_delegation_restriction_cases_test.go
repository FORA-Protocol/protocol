package helpers

import (
	"crypto/ed25519"
	"fmt"
	"strings"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// scopeCases are the holder, scope and expiry bounds.
func (f chainFixture) scopeCases() []chainCase {
	f.t.Helper()
	agentPub := f.agentPub
	exp := chainExp
	keys := []ed25519.PrivateKey{f.issuer, f.principal, f.agent, f.sub}
	mint := f.mint
	fail := chainFail
	c := f.c
	ok := f.ok
	return []chainCase{
		c(
			"holder_mismatch",
			"the terminal cnf.jkt is not the key the request proved",
			f.chain("quote:*", keys[:1]...).heldBy(agentPub).mint(f.t),
			fail(DelegationHolderMismatch, 1),
		),
		c(
			"oversized_token",
			"a token over 32768 bytes is refused before parsing",
			mint(
				1,
				"quote:*",
				tokenSpec{
					claims: map[string]any{
						"fora_advisory": map[string]any{"pad": strings.Repeat("a", MaxDelegationTokenBytes)},
					},
				},
			),
			fail(DelegationOversized, 0),
		),
		c(
			"child_scope_outside_parent",
			"",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"scope": "credit:read"}}),
			fail(DelegationScopeWidened, 2),
		),
		c(
			"child_narrows_wildcard",
			"publisher:news:read under publisher:*:read",
			mint(2, "publisher:*:read", tokenSpec{}, tokenSpec{claims: map[string]any{"scope": "publisher:news:read"}}),
			ok([]string{"publisher:news:read"}, 2),
		),
		c(
			"child_wildcard_widens_parent",
			"publisher:news:* under publisher:*:read",
			mint(2, "publisher:*:read", tokenSpec{}, tokenSpec{claims: map[string]any{"scope": "publisher:news:*"}}),
			fail(DelegationScopeWidened, 2),
		),
		c(
			"child_without_scope",
			"a child with no scope grants no scoped access and is still valid",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"scope": nil}}),
			ok(nil, 2),
		),
		c(
			"child_exp_later_than_parent",
			"",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"exp": exp + 1}}),
			fail(DelegationExpiryWidened, 2),
		),
	}
}

// withMirrors returns cc carrying the plaintext Delegation fields m.
func withMirrors(cc chainCase, m chainMirrors) chainCase {
	cc.Mirrors = &m
	return cc
}

// restrictionCases are caps, unknown claims, the advisory object and the mirrors.
func (f chainFixture) restrictionCases() []chainCase {
	f.t.Helper()
	mint := f.mint
	fail := chainFail
	c := f.c
	ok := f.ok
	return []chainCase{
		c(
			"spend_cap_unsupported",
			"this verifier enforces no cap, so a cap claim is refused rather than dropped",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"fora_max_spend_cents": 50000}}),
			fail(DelegationUnsupportedRestriction, 0),
		),
		c(
			"unknown_claim",
			"a claim the profile does not list is a restriction the verifier cannot evaluate",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"vendor:plan": "gold"}}),
			fail(DelegationUnknownClaim, 0),
		),
		c(
			"root_cap_unsupported",
			"a cap on the root under a clean child: claims are checked on every token",
			mint(2, "quote:*", tokenSpec{claims: map[string]any{"fora_max_spend_cents": 50000}}, tokenSpec{}),
			fail(DelegationUnsupportedRestriction, 0),
		),
		c(
			"root_unknown_claim",
			"an unknown claim on the root under a clean child",
			mint(2, "quote:*", tokenSpec{claims: map[string]any{"vendor:plan": "gold"}}, tokenSpec{}),
			fail(DelegationUnknownClaim, 0),
		),
		c(
			"middle_cap_unsupported",
			"a cap on the middle token of three",
			mint(3, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"fora_max_accesses": 10}}, tokenSpec{}),
			fail(DelegationUnsupportedRestriction, 0),
		),
		c(
			"middle_unknown_claim",
			"an unknown claim on the middle token of three",
			mint(3, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"vendor:plan": "gold"}}, tokenSpec{}),
			fail(DelegationUnknownClaim, 0),
		),
		c(
			"advisory_unknown_content_ignored",
			"",
			mint(
				1,
				"quote:*",
				tokenSpec{
					claims: map[string]any{
						"fora_advisory": map[string]any{"vendor": "x", "plan": map[string]any{"tier": 2}},
					},
				},
			),
			ok([]string{"quote:*"}, 1),
		),
		c(
			"advisory_shadows_profile_claim",
			"scope inside fora_advisory",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"fora_advisory": map[string]any{"scope": "*"}}}),
			fail(DelegationAdvisoryShadowsClaim, 0),
		),
		withMirrors(
			c(
				"mirrors_disagree_no_effect",
				"plaintext Delegation fields that disagree with the signed chain change nothing; an Exchange verifies the chain "+
					"and never reads them for trust",
				mint(1, "quote:*"),
				ok([]string{"quote:*"}, 1),
			),
			chainMirrors{
				Issuer:          "attacker.example",
				PrincipalDomain: "attacker.example",
				Scopes:          []string{"*"},
				ExpiresAt:       "2099-01-01T00:00:00Z",
			},
		),
	}
}

// rawSyntaxCases are a valid signature over bytes the JSON marshaller never
// produces, so only the syntax checks can refuse them.
func (f chainFixture) rawSyntaxCases() []chainCase {
	f.t.Helper()
	issuer := f.issuer
	exp := chainExp
	iss := chainIssuer
	holder := f.holder
	okAt := f.okAt
	fail := chainFail
	c := f.c
	ok := f.ok
	rawHeader := `{"alg":"EdDSA","typ":"fora-delegation+jwt"}`
	rawPayload := `{"iss":"` + iss + `","aud":["` + vectorio.ExchangeHost + `"],"exp":` + fmt.Sprintf(
		"%d",
		int64(exp),
	) + `,"scope":"quote:*","cnf":{"jkt":"` + holder + `"}}`
	rawGood := harness.SignCompactRaw(issuer, rawHeader, rawPayload)
	return []chainCase{
		c("raw_baseline", "the raw-signed root every raw syntax case starts from", rawGood, ok([]string{"quote:*"}, 1)),
		c(
			"payload_trailing_object",
			"a second JSON object after the claims object, under a valid signature",
			harness.SignCompactRaw(issuer, rawHeader, rawPayload+` {"scope":"*"}`),
			fail(DelegationMalformed, 0),
		),
		c(
			"payload_trailing_text",
			"text after the claims object, under a valid signature",
			harness.SignCompactRaw(issuer, rawHeader, rawPayload+`junk`),
			fail(DelegationMalformed, 0),
		),
		c(
			"payload_not_object",
			"a JSON array as payload",
			harness.SignCompactRaw(issuer, rawHeader, `[1]`),
			fail(DelegationMalformed, 0),
		),
		c(
			"header_b64_false",
			"RFC 7797 b64:false without crit",
			harness.SignCompactRaw(issuer, `{"alg":"EdDSA","typ":"fora-delegation+jwt","b64":false}`, rawPayload),
			fail(DelegationMalformed, 0),
		),
		c("signature_crlf", "CR LF appended to the signature segment", rawGood+"\r\n", fail(DelegationMalformed, 0)),
		c(
			"signature_padded",
			"a padding character in the signature segment",
			rawGood+"=",
			fail(DelegationMalformed, 0),
		),
		c(
			"exp_beyond_numeric_date_range",
			"exp 1e100 is finite but no date the profile can return",
			harness.SignCompactRaw(issuer, rawHeader, strings.Replace(rawPayload, fmt.Sprintf("%d", int64(exp)), "1e100", 1)),
			fail(DelegationBadClaim, 0),
		),
		c(
			"exp_negative",
			"",
			harness.SignCompactRaw(issuer, rawHeader, strings.Replace(rawPayload, fmt.Sprintf("%d", int64(exp)), "-1", 1)),
			fail(DelegationBadClaim, 0),
		),
		c(
			"exp_at_numeric_date_max",
			"253402300799 is the last accepted second",
			harness.SignCompactRaw(
				issuer,
				rawHeader,
				strings.Replace(rawPayload, fmt.Sprintf("%d", int64(exp)), "253402300799", 1),
			),
			okAt([]string{"quote:*"}, 1, time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)),
		),
	}
}
