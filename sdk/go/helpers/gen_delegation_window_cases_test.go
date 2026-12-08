package helpers

import (
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// timeCases are exp, nbf and the leeway.
func (f chainFixture) timeCases() []chainCase {
	f.t.Helper()
	now := chainNow
	exp := chainExp
	nowF := float64(chainNow.Unix())
	mint := f.mint
	okAt := f.okAt
	fail := chainFail
	c := f.c
	ok := f.ok
	return []chainCase{
		c(
			"exp_inside_leeway",
			"59 seconds past exp is accepted; the returned expiry is still exp",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"exp": nowF - 59}}),
			okAt([]string{"quote:*"}, 1, now.Add(-59*time.Second)),
		),
		c(
			"exp_at_leeway",
			"60 seconds past exp is expired",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"exp": nowF - 60}}),
			fail(DelegationExpired, 1),
		),
		c(
			"nbf_inside_leeway",
			"nbf 60 seconds ahead is accepted",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"nbf": nowF + 60}}),
			ok([]string{"quote:*"}, 1),
		),
		c(
			"nbf_beyond_leeway",
			"nbf 61 seconds ahead is not yet valid",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"nbf": nowF + 61}}),
			fail(DelegationNotYetValid, 1),
		),
		c(
			"root_nbf_beyond_leeway",
			"nbf on the root only, under a valid child: time is checked on every token",
			mint(2, "quote:*", tokenSpec{claims: map[string]any{"nbf": nowF + 61}}, tokenSpec{}),
			fail(DelegationNotYetValid, 1),
		),
		c(
			"middle_nbf_beyond_leeway",
			"nbf on the middle token of three",
			mint(3, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"nbf": nowF + 61}}, tokenSpec{}),
			fail(DelegationNotYetValid, 2),
		),
		c(
			"child_expires_first",
			"the effective expiry is the earliest exp in the chain",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"exp": exp - 600}}),
			okAt([]string{"quote:*"}, 2, now.Add(50*time.Minute)),
		),
	}
}

// audienceCases are the aud claim and its narrowing.
func (f chainFixture) audienceCases() []chainCase {
	f.t.Helper()
	mint := f.mint
	fail := chainFail
	c := f.c
	ok := f.ok
	return []chainCase{
		c(
			"audience_other_recipient",
			"aud names another Exchange",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"aud": "eu.exchange.example"}}),
			fail(DelegationAudienceMismatch, 1),
		),
		c(
			"audience_case_and_443_fold",
			"Exchange.Example:443 names exchange.example",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"aud": "Exchange.Example:443"}}),
			ok([]string{"quote:*"}, 1),
		),
		c(
			"audience_not_bare_host",
			"a URL is not a recipient identity",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"aud": "https://exchange.example"}}),
			fail(DelegationBadClaim, 0),
		),
		c(
			"child_widens_audience",
			"a child adds a recipient its parent did not list",
			mint(
				2,
				"quote:*",
				tokenSpec{},
				tokenSpec{claims: map[string]any{"aud": []string{vectorio.ExchangeHost, "eu.exchange.example"}}},
			),
			fail(DelegationAudienceWidened, 2),
		),
		c(
			"child_narrows_audience",
			"a child drops one of the parent's recipients",
			mint(
				2,
				"quote:*",
				tokenSpec{claims: map[string]any{"aud": []string{vectorio.ExchangeHost, "eu.exchange.example"}}},
				tokenSpec{},
			),
			ok([]string{"quote:*"}, 2),
		),
	}
}
