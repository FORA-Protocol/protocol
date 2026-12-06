package helpers

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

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

// dChain is the scenario's chain over the given signing keys, root first.
func dChain(keys ...ed25519.PrivateKey) testChain {
	return testChain{
		keys: keys, holder: dHolderPub, issuer: "marketdata.example",
		audience: dAud, scope: "quote:*", exp: dExp,
	}
}

func dInput(t *testing.T, token string) DelegationInput {
	t.Helper()
	return DelegationInput{
		Token:          []byte(token),
		TrustedIssuers: []TrustedIssuer{{Identity: "marketdata.example", Key: dIssuerPub}},
		Audience:       vectorio.ExchangeHost,
		Holder:         mustThumbprint(t, dHolderPub),
		Now:            dNow,
	}
}

func dVerify(t *testing.T, token string) (*VerifiedDelegation, error) {
	t.Helper()
	return VerifyDelegation(dInput(t, token))
}

func wantFailure(t *testing.T, err error, f DelegationFailure) {
	t.Helper()
	var de *DelegationError
	if !errors.As(err, &de) {
		t.Fatalf("want DelegationError %s, got %v", f, err)
	}
	if de.Failure != f {
		t.Fatalf("want failure %s, got %s (%v)", f, de.Failure, err)
	}
	if !errors.Is(err, ErrDelegationInvalid) {
		t.Fatal("DelegationError must unwrap to ErrDelegationInvalid")
	}
}

type passingChain struct {
	name  string
	depth int
	specs []tokenSpec
	want  []string
}

// passingChains are chains of the scenario's keys that verify, with their scopes.
func passingChains() []passingChain {
	return []passingChain{
		{"root_only_eddsa", 1, []tokenSpec{{}}, []string{"earnings:*", "quote:*"}},
		{
			"two_tokens_child_ed25519",
			2,
			[]tokenSpec{{}, {alg: "Ed25519", claims: map[string]any{"scope": "earnings:*"}}},
			[]string{"earnings:*"},
		},
		{
			"mixed_root_ed25519_child_eddsa",
			2,
			[]tokenSpec{{alg: "Ed25519"}, {claims: map[string]any{"scope": "quote:AAPL"}}},
			[]string{"quote:AAPL"},
		},
		{
			"four_tokens",
			4,
			[]tokenSpec{{}, {}, {alg: "Ed25519"}, {claims: map[string]any{"scope": "earnings:q1"}}},
			[]string{"earnings:q1"},
		},
		{
			"child_narrows_wildcard",
			2,
			[]tokenSpec{
				{claims: map[string]any{"scope": "publisher:*:read"}},
				{claims: map[string]any{"scope": "publisher:news:read"}},
			},
			[]string{"publisher:news:read"},
		},
		{"child_without_scope_grants_nothing", 2, []tokenSpec{{}, {claims: map[string]any{"scope": nil}}}, nil},
		{"advisory_ignored_jti_nbf_iat_sub_accepted", 1, []tokenSpec{{claims: map[string]any{
			"jti": "md-1", "nbf": dExp - 7200, "iat": dExp - 3600, "sub": "thistlecomb",
			"fora_advisory": map[string]any{"vendor": "x", "plan": map[string]any{"tier": 2}},
		}}}, []string{"earnings:*", "quote:*"}},
		{
			"root_jwk_ignored",
			1,
			[]tokenSpec{{header: map[string]any{"jwk": publicJWK(dOtherPub)}}},
			[]string{"earnings:*", "quote:*"},
		},
		{"kid_ignored", 1, []tokenSpec{{header: map[string]any{"kid": "md-2026"}}}, []string{"earnings:*", "quote:*"}},
		{
			"aud_string_and_443_folds",
			1,
			[]tokenSpec{{claims: map[string]any{"aud": strings.ToUpper(vectorio.ExchangeHost) + ":443"}}},
			[]string{"earnings:*", "quote:*"},
		},
		{
			"child_drops_an_audience",
			2,
			[]tokenSpec{{claims: map[string]any{"aud": []string{vectorio.ExchangeHost, "eu." + vectorio.ExchangeHost}}}, {}},
			[]string{"earnings:*", "quote:*"},
		},
	}
}

func TestVerifyDelegation_ChainsThatPass(t *testing.T) {
	keys := []ed25519.PrivateKey{dIssuerPriv, dPrincipal, dAgent, dSub}
	for _, c := range passingChains() {
		t.Run(c.name, func(t *testing.T) {
			tok := dChain(keys[:c.depth]...).scoped("quote:* earnings:*").mint(t, c.specs...)
			got, err := dVerify(t, tok)
			if err != nil {
				t.Fatal(err)
			}
			if got.RootIssuer != "marketdata.example" || got.Holder != mustThumbprint(t, dHolderPub) ||
				got.Depth != c.depth {
				t.Fatalf("unexpected result %+v", got)
			}
			if strings.Join(got.Scopes, " ") != strings.Join(c.want, " ") {
				t.Fatalf("scopes = %v, want %v", got.Scopes, c.want)
			}
			if !got.ExpiresAt.Equal(dNow.Add(time.Hour)) {
				t.Fatalf("expiry = %v", got.ExpiresAt)
			}
		})
	}
}

func TestVerifyDelegation_EffectiveExpiryIsTheEarliest(t *testing.T) {
	keys := []ed25519.PrivateKey{dIssuerPriv, dPrincipal, dAgent}
	tok := dChain(
		keys...).mint(t, tokenSpec{},
		tokenSpec{claims: map[string]any{"exp": dExp - 600}},
		tokenSpec{claims: map[string]any{"exp": dExp - 600}})
	got, err := dVerify(t, tok)
	if err != nil {
		t.Fatal(err)
	}
	if !got.ExpiresAt.Equal(dNow.Add(50 * time.Minute)) {
		t.Fatalf("expiry = %v, want the children's", got.ExpiresAt)
	}
}

// delegationRefusal is one token and the failure it is refused with.
type delegationRefusal struct {
	name  string
	token string
	want  DelegationFailure
}

// runRefusals verifies each token and requires its declared failure.
func runRefusals(t *testing.T, cases []delegationRefusal) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := dVerify(t, c.token)
			wantFailure(t, err, c.want)
		})
	}
}

// dRoot is the scenario's one-token chain with its token changed by spec.
func dRoot(t *testing.T, spec tokenSpec) string {
	t.Helper()
	return dChain(dIssuerPriv).mint(t, spec)
}

// dPair is the scenario's two-token chain with its tokens changed by the specs.
func dPair(t *testing.T, rootSpec, childSpec tokenSpec) string {
	t.Helper()
	return dChain(dIssuerPriv, dPrincipal).scoped("quote:* publisher:*:read").mint(t, rootSpec, childSpec)
}

func TestVerifyDelegation_Refusals(t *testing.T) {
	runRefusals(t, slices.Concat(
		headerRefusals(t),
		claimRefusals(t),
		trustAndWindowRefusals(t),
		linkageRefusals(t),
		narrowingRefusals(t),
	))
}

// headerRefusals are tokens refused for their syntax or protected header.
func headerRefusals(t *testing.T) []delegationRefusal {
	t.Helper()
	root1 := func(spec tokenSpec) string { return dRoot(t, spec) }
	return []delegationRefusal{
		{"not_a_jws", "abc", DelegationMalformed},
		{"alg_es256", root1(tokenSpec{alg: "ES256"}), DelegationBadAlg},
		{"typ_missing", root1(tokenSpec{header: map[string]any{"typ": nil}}), DelegationBadTyp},
		{"typ_jwt", root1(tokenSpec{header: map[string]any{"typ": "JWT"}}), DelegationBadTyp},
		{
			"crit_present",
			root1(tokenSpec{header: map[string]any{"crit": []string{"b64"}, "b64": false}}),
			DelegationCritPresent,
		},
	}
}

// claimRefusals are missing, malformed and unsupported claims.
func claimRefusals(t *testing.T) []delegationRefusal {
	t.Helper()
	root1 := func(spec tokenSpec) string { return dRoot(t, spec) }
	return []delegationRefusal{
		{"iss_missing", root1(tokenSpec{claims: map[string]any{"iss": nil}}), DelegationMissingClaim},
		{"aud_missing", root1(tokenSpec{claims: map[string]any{"aud": nil}}), DelegationMissingClaim},
		{"cnf_missing", root1(tokenSpec{claims: map[string]any{"cnf": nil}}), DelegationMissingClaim},
		{"exp_missing", root1(tokenSpec{claims: map[string]any{"exp": nil}}), DelegationMissingClaim},
		{"exp_string", root1(tokenSpec{claims: map[string]any{"exp": "1781787345"}}), DelegationBadClaim},
		{"nbf_string", root1(tokenSpec{claims: map[string]any{"nbf": "soon"}}), DelegationBadClaim},
		{"jti_empty", root1(tokenSpec{claims: map[string]any{"jti": ""}}), DelegationBadClaim},
		{
			"aud_not_bare_host",
			root1(tokenSpec{claims: map[string]any{"aud": vectorio.ExchangeURL}}),
			DelegationBadClaim,
		},
		{"aud_empty_array", root1(tokenSpec{claims: map[string]any{"aud": []string{}}}), DelegationBadClaim},
		{
			"cnf_jkt_not_thumbprint",
			root1(tokenSpec{claims: map[string]any{"cnf": map[string]any{"jkt": "short"}}}),
			DelegationBadClaim,
		},
		{"unknown_claim", root1(tokenSpec{claims: map[string]any{"vendor:plan": "gold"}}), DelegationUnknownClaim},
		{
			"spend_cap_unsupported",
			root1(tokenSpec{claims: map[string]any{"fora_max_spend_cents": 50000}}),
			DelegationUnsupportedRestriction,
		},
		{
			"access_cap_unsupported",
			root1(tokenSpec{claims: map[string]any{"fora_max_accesses": 10}}),
			DelegationUnsupportedRestriction,
		},
		{
			"advisory_shadows_scope",
			root1(tokenSpec{claims: map[string]any{"fora_advisory": map[string]any{"scope": "*"}}}),
			DelegationAdvisoryShadowsClaim,
		},
		{"advisory_not_object", root1(tokenSpec{claims: map[string]any{"fora_advisory": "x"}}), DelegationBadClaim},
	}
}

// trustAndWindowRefusals are the issuer, the time window, the audience and the holder.
func trustAndWindowRefusals(t *testing.T) []delegationRefusal {
	t.Helper()
	root1 := func(spec tokenSpec) string { return dRoot(t, spec) }
	return []delegationRefusal{
		{
			"untrusted_issuer",
			root1(tokenSpec{claims: map[string]any{"iss": "other.example"}}),
			DelegationUntrustedIssuer,
		},
		{
			"root_signed_by_other_key",
			dChain(dOther).mint(t),
			DelegationBadSignature,
		},
		{
			"expired_at_leeway_boundary",
			root1(tokenSpec{claims: map[string]any{"exp": float64(dNow.Unix()) - 60}}),
			DelegationExpired,
		},
		{
			"not_yet_valid_beyond_leeway",
			root1(tokenSpec{claims: map[string]any{"nbf": float64(dNow.Unix()) + 61}}),
			DelegationNotYetValid,
		},
		{
			"audience_other_recipient",
			root1(tokenSpec{claims: map[string]any{"aud": "eu." + vectorio.ExchangeHost}}),
			DelegationAudienceMismatch,
		},
		{
			"audience_other_port",
			root1(tokenSpec{claims: map[string]any{"aud": vectorio.ExchangeHost + ":8443"}}),
			DelegationAudienceMismatch,
		},
		{
			"holder_mismatch",
			dChain(dIssuerPriv).heldBy(dOtherPub).mint(t),
			DelegationHolderMismatch,
		},
	}
}

// linkageRefusals are broken links from one token to the next.
func linkageRefusals(t *testing.T) []delegationRefusal {
	t.Helper()
	chain2 := func(child tokenSpec) string { return dPair(t, tokenSpec{}, child) }
	ecJWK := map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
		"y":   "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
	}
	ed448JWK := map[string]any{"kty": "OKP", "crv": "Ed448", "x": strings.Repeat("A", 76)}
	return []delegationRefusal{
		{"child_without_jwk", chain2(tokenSpec{header: map[string]any{"jwk": nil}}), DelegationBadJWK},
		{"child_jwk_ec", chain2(tokenSpec{header: map[string]any{"jwk": ecJWK}}), DelegationBadJWK},
		{"child_jwk_ed448", chain2(tokenSpec{header: map[string]any{"jwk": ed448JWK}}), DelegationBadJWK},
		{
			"child_jwk_not_parents_cnf",
			chain2(tokenSpec{header: map[string]any{"jwk": publicJWK(dOtherPub)}}),
			DelegationJWKMismatch,
		},
		{
			"child_iss_wrong_with_valid_linkage",
			chain2(tokenSpec{claims: map[string]any{"iss": "thistlecomb"}}),
			DelegationChildIssuerMismatch,
		},
		{"child_signed_by_other_key", forgedChild(t), DelegationBadSignature},
	}
}

// narrowingRefusals are children that widen their parent, and over-deep chains.
func narrowingRefusals(t *testing.T) []delegationRefusal {
	t.Helper()
	root1 := func(spec tokenSpec) string { return dRoot(t, spec) }
	chain2 := func(r, c tokenSpec) string { return dPair(t, r, c) }
	return []delegationRefusal{
		{
			"child_exp_later_than_parent",
			chain2(tokenSpec{}, tokenSpec{claims: map[string]any{"exp": dExp + 1}}),
			DelegationExpiryWidened,
		},
		{
			"child_adds_audience",
			chain2(
				tokenSpec{},
				tokenSpec{claims: map[string]any{"aud": []string{vectorio.ExchangeHost, "eu." + vectorio.ExchangeHost}}},
			),
			DelegationAudienceWidened,
		},
		{
			"child_scope_outside_parent",
			chain2(tokenSpec{}, tokenSpec{claims: map[string]any{"scope": "credit:read"}}),
			DelegationScopeWidened,
		},
		{
			"child_wildcard_widens_parent",
			chain2(tokenSpec{}, tokenSpec{claims: map[string]any{"scope": "publisher:news:*"}}),
			DelegationScopeWidened,
		},
		{
			"child_scope_under_scopeless_parent",
			chain2(
				tokenSpec{claims: map[string]any{"scope": nil}},
				tokenSpec{claims: map[string]any{"scope": "quote:*"}},
			),
			DelegationScopeWidened,
		},
		{
			"five_tokens",
			dChain(dIssuerPriv, dPrincipal, dAgent, dSub, dOther).mint(t),
			DelegationTooDeep,
		},
		{"fora_parent_not_a_jws", root1(tokenSpec{claims: map[string]any{"fora_parent": "nope"}}), DelegationMalformed},
	}
}

func TestVerifyDelegation_RawSyntax(t *testing.T) {
	// A valid root, as raw header and payload strings, then mutated below the
	// JSON layer: every mutation keeps a valid signature over the bytes sent.
	header := `{"alg":"EdDSA","typ":"fora-delegation+jwt"}`
	exp := strconv.FormatInt(int64(dExp), 10)
	payload := `{"iss":"marketdata.example","aud":["` + vectorio.ExchangeHost + `"],"exp":` + exp +
		`,"scope":"quote:*","cnf":{"jkt":"` + mustThumbprint(t, dHolderPub) + `"}}`
	good := signCompactRaw(dIssuerPriv, header, payload)
	if _, err := dVerify(t, good); err != nil {
		t.Fatalf("baseline raw token must verify: %v", err)
	}
	runRefusals(t, []delegationRefusal{
		{"trailing_second_object", signCompactRaw(dIssuerPriv, header, payload+` {"scope":"*"}`), DelegationMalformed},
		{"trailing_garbage", signCompactRaw(dIssuerPriv, header, payload+`junk`), DelegationMalformed},
		{"payload_not_an_object", signCompactRaw(dIssuerPriv, header, `[1]`), DelegationMalformed},
		{"header_trailing_garbage", signCompactRaw(dIssuerPriv, header+`x`, payload), DelegationMalformed},
		{
			"b64_false_without_crit",
			signCompactRaw(dIssuerPriv, `{"alg":"EdDSA","typ":"fora-delegation+jwt","b64":false}`, payload),
			DelegationMalformed,
		},
		{"crlf_after_signature", good + "\r\n", DelegationMalformed},
		{"crlf_inside_signature", good[:len(good)-4] + "\r\n" + good[len(good)-4:], DelegationMalformed},
		{"padded_segment", good + "=", DelegationMalformed},
		{"empty_segment", strings.Replace(good, ".", "..", 1), DelegationMalformed},
		{
			"exp_1e100",
			signCompactRaw(dIssuerPriv, header, strings.Replace(payload, exp, "1e100", 1)),
			DelegationBadClaim,
		},
		{
			"exp_negative",
			signCompactRaw(dIssuerPriv, header, strings.Replace(payload, exp, "-1", 1)),
			DelegationBadClaim,
		},
		{
			"nbf_beyond_range",
			signCompactRaw(dIssuerPriv, header, strings.Replace(payload, `"scope"`, `"nbf":253402300800,"scope"`, 1)),
			DelegationBadClaim,
		},
	})
	max := signCompactRaw(dIssuerPriv, header, strings.Replace(payload, exp, "253402300799", 1))
	got, err := dVerify(t, max)
	if err != nil || got.ExpiresAt.Year() != 9999 {
		t.Fatalf("the largest NumericDate must verify and convert exactly: %v %v", got, err)
	}
}

func TestVerifyDelegation_SizeLimitBeforeParsing(t *testing.T) {
	in := dInput(t, strings.Repeat("a", MaxDelegationTokenBytes+1))
	_, err := VerifyDelegation(in)
	wantFailure(t, err, DelegationOversized)
	in.Token = []byte(strings.Repeat("a", MaxDelegationTokenBytes))
	_, err = VerifyDelegation(in)
	wantFailure(t, err, DelegationMalformed) // size passed, structure did not
}

func TestVerifyDelegation_ParentSubstitution(t *testing.T) {
	// A child minted under one root is re-attached to another valid root whose
	// cnf names a different principal: the child's jwk no longer matches.
	keys := []ed25519.PrivateKey{dIssuerPriv, dPrincipal}
	good := dChain(keys...).mint(t)
	otherRoot := dChain(dIssuerPriv).heldBy(dOtherPub).mint(t)
	child := dChain(keys...).mint(t, tokenSpec{}, tokenSpec{claims: map[string]any{"fora_parent": otherRoot}})
	if _, err := dVerify(t, good); err != nil {
		t.Fatal(err)
	}
	_, err := dVerify(t, child)
	wantFailure(t, err, DelegationJWKMismatch)
}
